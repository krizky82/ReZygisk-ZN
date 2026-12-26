#include <stdlib.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <dlfcn.h>
#include <regex.h>

#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/sysmacros.h>

#include <unistd.h>

#include <csoloader.h>
#include <plti.h>

#include "daemon.h"
#include "misc.h"
#include "module.h"

#include "art_method.h"
#include "cpp_strings.h"

void *start_addr = NULL;
size_t block_size = 0;

/* INFO: Flag indices */
enum {
  POST_SPECIALIZE,
  APP_FORK_AND_SPECIALIZE,
  APP_SPECIALIZE,
  SERVER_FORK_AND_SPECIALIZE,
  DO_REVERT_UNMOUNT,
  SKIP_FD_SANITIZATION,

  FLAG_MAX
};

#define MAX_FD_SIZE 32768
#define MAX_REGISTER_INFO 64
#define MAX_IGNORE_INFO 64
#define MAX_EXEMPTED_FDS 128

#define FD_ALLOW(ctx, fd)       ((ctx)->allowed_fds[(fd) >> 6] |= (1ull << ((fd) & 63)))
#define FD_DISALLOW(ctx, fd)    ((ctx)->allowed_fds[(fd) >> 6] &= ~(1ull << ((fd) & 63)))
#define FD_IS_ALLOWED(ctx, fd)  (((ctx)->allowed_fds[(fd) >> 6] & (1ull << ((fd) & 63))) != 0)

struct register_info {
  regex_t regex;
  char *symbol;
  void *callback;
  void **backup;
};

struct ignore_info {
  regex_t regex;
  char *symbol;
};

struct zygisk_context {
  JNIEnv *env;
  union {
    void *ptr;
    struct app_specialize_args_v5 *app;
    struct server_specialize_args_v1 *server;
  } args;

  const char *process;

  int pid;
  uint32_t flags;
  uint32_t info_flags;
  uint64_t allowed_fds[MAX_FD_SIZE / 64];
  bool fds_recorded;
  int exempted_fds[MAX_EXEMPTED_FDS];
  size_t exempted_fds_count;

  pthread_mutex_t hook_info_lock;
  struct register_info register_info[MAX_REGISTER_INFO];
  size_t register_info_count;
  struct ignore_info ignore_info[MAX_IGNORE_INFO];
  size_t ignore_info_count;
};

/* INFO: Current context */
static struct zygisk_context *g_ctx = NULL;

/* INFO: Helper macros for flags */
#define FLAG_SET(ctx, f) ((ctx)->flags |= (1u << (f)))
#define FLAG_GET(ctx, f) (((ctx)->flags & (1u << (f))) != 0)

#define DCL_PRE_POST(name)                                   \
  static void rz_## name ##_pre(struct zygisk_context *ctx); \
  static void rz_## name ##_post(struct zygisk_context *ctx)

/* INFO: Early declarations */
static void rz_init(struct zygisk_context *ctx, JNIEnv *env, void *args);
static void rz_cleanup(struct zygisk_context *ctx);

DCL_PRE_POST(run_modules);
DCL_PRE_POST(fork);
DCL_PRE_POST(app_specialize);
DCL_PRE_POST(nativeForkAndSpecialize);
DCL_PRE_POST(nativeSpecializeAppProcess);
DCL_PRE_POST(nativeForkSystemServer);

#undef DCL_PRE_POST

static inline bool is_zygote_child(struct zygisk_context *ctx) {
  return ctx->pid <= 0;
}

struct plt_hook_entry {
  const char *lib_path;
  const char *symbol;
  void *new_func;
  void **backup;
};

struct jni_hook_entry {
  uintptr_t orig;
  uintptr_t backup;
};

struct plti plti_ctx;

static struct plt_hook_entry *plt_hook_list = NULL;
static size_t plt_hook_list_count = 0;

static struct jni_hook_entry *jni_hook_list = NULL;
static size_t jni_hook_list_count = 0;
static bool art_stash_failed = false;

struct rezygisk_module *zygisk_modules = NULL;
size_t zygisk_module_length = 0;

static bool should_unmap_zygisk = false;
static bool enable_unloader = false;

/* INFO: Helper function to add to PLT hook list */
static bool plt_hook_list_add(const char *lib_path, const char *symbol, void *new_func, void **backup) {
  struct plt_hook_entry *new_plt_hook_list = realloc(plt_hook_list, (plt_hook_list_count + 1) * sizeof(struct plt_hook_entry));
  if (!new_plt_hook_list) {
    LOGE("Failed to reallocate buffer for PLT hook list");

    return false;
  }
  plt_hook_list = new_plt_hook_list;

  plt_hook_list[plt_hook_list_count].lib_path = lib_path;
  plt_hook_list[plt_hook_list_count].symbol = symbol;
  plt_hook_list[plt_hook_list_count].new_func = new_func;
  plt_hook_list[plt_hook_list_count].backup = backup;
  plt_hook_list_count++;

  return true;
}

static bool update_mnt_ns(enum mount_namespace_state mns_state, bool dry_run) {
  char ns_path[PATH_MAX];
  if (!rezygiskd_update_mns(mns_state, ns_path, sizeof(ns_path))) {
    PLOGE("Failed to update mount namespace");

    return false;
  }

  if (dry_run) return true;

  int updated_ns = open(ns_path, O_RDONLY | O_CLOEXEC);
  if (updated_ns == -1) {
    PLOGE("Failed to open mount namespace [%s]", ns_path);

    return false;
  }

  const char *mns_state_str = "unknown";
  if (mns_state == Clean) mns_state_str = "clean";
  if (mns_state == Mounted) mns_state_str = "mounted";
  (void)mns_state_str;

  LOGD("set mount namespace to [%s] fd=[%d]: %s", ns_path, updated_ns, mns_state_str);

  if (setns(updated_ns, CLONE_NEWNS) == -1) {
    PLOGE("Failed to set mount namespace [%s]", ns_path);

    close(updated_ns);

    return false;
  }

  close(updated_ns);

  return true;
}

/* INFO: Hook function declarations */
#define DCL_HOOK_FUNC(ret, func, ...) \
  ret (*old_##func)(__VA_ARGS__);     \
  ret new_##func(__VA_ARGS__)

/* INFO: ReZygisk already performs a fork in zygisk_context::fork_pre, because of that,
           we avoid duplicate fork in nativeForkAndSpecialize and nativeForkSystemServer
           by caching the pid in fork_pre function and only performing fork if the pid
           is non-0, or in other words, if we (libzygisk.so) already forked.
*/
static void sync_art_pages(void);
DCL_HOOK_FUNC(int, fork) {
  if (g_ctx && g_ctx->pid >= 0) return g_ctx->pid;

  /* INFO: Sync ART pages so the forked child doesn't inherit stale pages */
  sync_art_pages();

  return old_fork();
}

/* INFO: file_path is a std::string in the actual class. We represent it as opaque bytes. */
#ifdef __LP64__
  #define STD_STRING_SIZE 24
#else
  #define STD_STRING_SIZE 12
#endif

struct FileDescriptorInfo {
  const int fd;
  const struct stat stat;
  /* INFO: std::string, actually */
  char file_path_storage[STD_STRING_SIZE];
  const int open_flags;
  const int fd_flags;
  const int fs_flags;
  const off_t offset;
  const bool is_sock;
};

/* INFO: This hook avoids that umounted overlays made by root modules lead to Zygote
           to Abort its operation as it cannot open anymore.

   SOURCES:
     - https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-14.0.0_r1/core/jni/fd_utils.cpp#346
     - https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-14.0.0_r1/core/jni/fd_utils.cpp#544
     - https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-14.0.0_r1/core/jni/com_android_internal_os_Zygote.cpp#2329
*/
/* INFO: Bionic fdsan (API 29+) aborts with SIGABRT when closing an fd that still
           carries an owner tag. Temporarily disable fdsan around our fd-close calls
           and restore the previous error level immediately afterward. */
typedef int (*fdsan_get_fn)(void);
typedef int (*fdsan_set_fn)(int);

static int fdsan_suppress(fdsan_set_fn *out_set) {
  static fdsan_get_fn get_fn;
  static fdsan_set_fn set_fn;
  static bool resolved;
  if (!resolved) {
    get_fn = (fdsan_get_fn)dlsym(RTLD_DEFAULT, "android_fdsan_get_error_level");
    set_fn = (fdsan_set_fn)dlsym(RTLD_DEFAULT, "android_fdsan_set_error_level");
    resolved = true;
  }
  if (!get_fn || !set_fn) {
    *out_set = NULL;
    return 0;
  }
  int prev = get_fn();
  if (prev != 0) set_fn(0); /* ANDROID_FDSAN_ERROR_LEVEL_DISABLED */
  *out_set = set_fn;
  return prev;
}

static void fdsan_restore(fdsan_set_fn set_fn, int prev) {
  if (set_fn && prev != 0) set_fn(prev);
}

DCL_HOOK_FUNC(void, _ZNK18FileDescriptorInfo14ReopenOrDetach, void *_this, void *fail_fn) {
  const int fd = *(const int *)((uintptr_t)_this + offsetof(struct FileDescriptorInfo, fd));
  /* INFO: The field offsets above are hardcoded for the current AOSP layout. Validate fd
             before reading file_path_storage so a layout shift cannot dereference garbage. */
  if (fd < 0 || fd >= 65536)
    goto bypass_fd_check;

  const void *file_path_std_string = (const void *)((uintptr_t)_this + offsetof(struct FileDescriptorInfo, file_path_storage));
  const char *file_path = read_std_string(file_path_std_string);
  const uint8_t is_sock_raw = *(const uint8_t *)((uintptr_t)_this + offsetof(struct FileDescriptorInfo, is_sock));
  const int fd_flags = *(const int *)((uintptr_t)_this + offsetof(struct FileDescriptorInfo, fd_flags));
  const bool is_sock = is_sock_raw == 1;

  /* INFO: A bool that is neither 0 nor 1, or fd_flags with bits other than FD_CLOEXEC,
             means the struct layout no longer matches AOSP: let the original handle it. */
  if (is_sock_raw > 1 || (fd_flags & ~FD_CLOEXEC) != 0)
    goto bypass_fd_check;

  if (!file_path || file_path[0] != '/')
    goto bypass_fd_check;

  if (is_sock)
    goto bypass_fd_check;

  if (strncmp(file_path, "/memfd:/boot-image-methods.art", strlen("/memfd:/boot-image-methods.art")) == 0)
    goto bypass_fd_check;

  if (access(file_path, F_OK) == -1) {
    LOGD("Failed to open file %s, detaching it", file_path);

    fdsan_set_fn fdsan_set = NULL;
    int prev_fdsan = fdsan_suppress(&fdsan_set);
    close(fd);
    fdsan_restore(fdsan_set, prev_fdsan);

    return;
  }

  bypass_fd_check:
    old__ZNK18FileDescriptorInfo14ReopenOrDetach(_this, fail_fn);
}

/* INFO: Android 18 split ReopenOrDetach into ReopenFile (skips O_PATH) and DetachSocket. */
DCL_HOOK_FUNC(void, _ZNK18FileDescriptorInfo10ReopenFile, void *_this, void *fail_fn) {
  const int fd = *(const int *)((uintptr_t)_this + offsetof(struct FileDescriptorInfo, fd));
  if (fd < 0 || fd >= 65536)
    goto bypass_fd_check;

  const void *file_path_std_string = (const void *)((uintptr_t)_this + offsetof(struct FileDescriptorInfo, file_path_storage));
  const char *file_path = read_std_string(file_path_std_string);
  const int open_flags = *(const int *)((uintptr_t)_this + offsetof(struct FileDescriptorInfo, open_flags));
  const int fd_flags = *(const int *)((uintptr_t)_this + offsetof(struct FileDescriptorInfo, fd_flags));

  if ((fd_flags & ~FD_CLOEXEC) != 0)
    goto bypass_fd_check;

  if (!file_path || file_path[0] != '/')
    goto bypass_fd_check;

  if (open_flags & O_PATH)
    goto bypass_fd_check;

  if (strncmp(file_path, "/memfd:/boot-image-methods.art", strlen("/memfd:/boot-image-methods.art")) == 0)
    goto bypass_fd_check;

  if (access(file_path, F_OK) == -1) {
    LOGD("Failed to open file %s, detaching it", file_path);

    fdsan_set_fn fdsan_set = NULL;
    int prev_fdsan = fdsan_suppress(&fdsan_set);
    close(fd);
    fdsan_restore(fdsan_set, prev_fdsan);

    return;
  }

  bypass_fd_check:
    old__ZNK18FileDescriptorInfo10ReopenFile(_this, fail_fn);
}

static bool unhook_functions(void);
/* INFO: Self-unloading is not a direct task, it requires the utilization of tail
           optimization, which requires the signature to be the same as munmap, or
           else munmap will be executed and will try to reach our code, leading to
           a segmentation fault.

         To counter that, we hook pthread_attr_setstacksize, which is called around
           when the VM daemon starts, to allow this to happen before the app can
           execute code.
*/
DCL_HOOK_FUNC(int, pthread_attr_setstacksize, void *target, size_t size) {
  int res = old_pthread_attr_setstacksize((pthread_attr_t *)target, size);
  LOGV("Call pthread_attr_setstacksize in [tid, pid]: %d, %d", gettid(), getpid());

  if (!enable_unloader) return res;

  /* INFO: Only perform unloading on the main thread */
  if (gettid() != getpid()) return res;

  if (should_unmap_zygisk) {
    if (!unhook_functions()) {
      should_unmap_zygisk = false;
    }

    csoloader_deinit();

    if (!should_unmap_zygisk) {
      LOGW("Failed to unmap libzygisk.so, skipping munmap");

      enable_unloader = false;

      free(zygisk_modules);
      zygisk_modules = NULL;

      plti_deinit(&plti_ctx);

      return res;
    }

    /* INFO: Modules might use libzygisk.so after postAppSpecialize. We can only
               free it when we are really before our unmap. */
    free(zygisk_modules);
    zygisk_modules = NULL;

    plti_deinit(&plti_ctx);

    LOGD("unmap libzygisk.so loaded at %p with size %zu", start_addr, block_size);

    [[clang::musttail]] return munmap(start_addr, block_size);
  }

  return res;
}

static void initialize_jni_hook(void);
DCL_HOOK_FUNC(char *, strdup, const char *str) {
  if (strcmp(str, "com.android.internal.os.ZygoteInit") == 0) {
    LOGV("strdup %s", str);

    initialize_jni_hook();
  }

  return old_strdup(str);
}

static void hook_unloader(void);
/*
  INFO: Our goal is to get called after libart.so is loaded, but before ART actually starts running.
          If we are too early, we won't find libart.so in maps, and if we are too late, we could make other
          threads crash if they try to use the PLT while we are in the process of hooking it.
          For this task, hooking property_get was chosen as there are lots of calls to this, so it's
          relatively unlikely to break.

        After we succeed in getting called at a point where libart.so is already loaded, we will ignore
          the rest of the property_get calls.
  SOURCES:
   - https://github.com/aosp-mirror/platform_frameworks_base/blob/1cdfff555f4a21f71ccc978290e2e212e2f8b168/core/jni/AndroidRuntime.cpp#L1266
   - https://github.com/aosp-mirror/platform_frameworks_base/blob/1cdfff555f4a21f71ccc978290e2e212e2f8b168/core/jni/AndroidRuntime.cpp#L791
*/
DCL_HOOK_FUNC(int, property_get, const char *key, char *value, const char *default_value) {
  hook_unloader();

  return old_property_get(key, value, default_value);
}

#undef DCL_HOOK_FUNC

static bool stash_art_page(uintptr_t addr) {
  size_t pagesize = (size_t)getpagesize();
  uintptr_t page = addr & ~(pagesize - 1);

  for (size_t i = 0; i < jni_hook_list_count; i++) {
    if (jni_hook_list[i].orig == page) return true;
  }

  struct jni_hook_entry *tmp_jni_hook_list = realloc(jni_hook_list, (jni_hook_list_count + 1) * sizeof(struct jni_hook_entry));
  if (!tmp_jni_hook_list) {
    LOGE("Failed to reallocate buffer for JNI hook list");
    art_stash_failed = true;

    return false;
  }
  jni_hook_list = tmp_jni_hook_list;

  /* INFO: Reserve in the highest free address below the stack (past stack_guard_gap)
             so moving the backup VMA back never leaves a VMA gap. Bound probe count and
             fall back to kernel-chosen mmap if RLIMIT_STACK is unlimited or fragmented. */
  void *backup = MAP_FAILED;
  struct rlimit stack_limit;
  uintptr_t stack_sz = 8u * 1024u * 1024u;
  if (getrlimit(RLIMIT_STACK, &stack_limit) == 0 && stack_limit.rlim_cur != RLIM_INFINITY) {
    stack_sz = (uintptr_t)stack_limit.rlim_cur;
    if (stack_sz > 64u * 1024u * 1024u) stack_sz = 64u * 1024u * 1024u;
  }
  uintptr_t sp_page = (uintptr_t)&stack_limit & ~(pagesize - 1);
  uintptr_t offset = stack_sz + pagesize * 257;

  uintptr_t hint = sp_page > offset ? sp_page - offset : 0;
  uintptr_t lowest = 0;
  for (unsigned int probes = 0; probes < 256 && hint > lowest; probes++) {
    void *base = mmap((void *)hint, pagesize, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) break;

    if ((uintptr_t)base == hint) {
      backup = base;

      break;
    }

    if (!lowest) lowest = (uintptr_t)base;
    munmap(base, pagesize);

    if (hint < pagesize) break;
    hint -= pagesize;
  }

  if (backup == MAP_FAILED) {
    backup = mmap(NULL, pagesize, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  }

  if (backup == MAP_FAILED) {
    LOGE("Failed to allocate backup page for ART page at %p", (void *)page);
    art_stash_failed = true;

    return false;
  }

  if (mremap((void *)page, pagesize, pagesize, MREMAP_FIXED | MREMAP_MAYMOVE, backup) == MAP_FAILED) {
    PLOGE("Failed to move ART page at %p to backup", (void *)page);

    munmap(backup, pagesize);
    art_stash_failed = true;

    return false;
  }

  if (mmap((void *)page, pagesize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED) {
    PLOGE("Failed to map anonymous ART page at %p", (void *)page);

    mremap(backup, pagesize, pagesize, MREMAP_FIXED | MREMAP_MAYMOVE, (void *)page);
    art_stash_failed = true;

    return false;
  }

  memcpy((void *)page, backup, pagesize);
  jni_hook_list[jni_hook_list_count++] = (struct jni_hook_entry){ .orig = page, .backup = (uintptr_t)backup };
  return true;
}

static bool can_hook_jni = false;
static jint MODIFIER_NATIVE = 0;
static jmethodID member_getModifiers = NULL;

/* INFO: Reflection-based resolution for ReZygisk's own zygote hooks.
           Probing candidate signatures with GetMethodID/GetStaticMethodID throws
           NoSuchMethodError for every miss, which is a detectable JNI exception
           side effect. Enumerating getDeclaredMethods() resolves the real native
           method signature directly without speculative lookups.
           No reliance on access flags (upstream's amethod_get_access_flags is
           documented broken); candidate name+signature matching is authoritative. */
static jmethodID zrs_get_declared_methods_mid = NULL;
static jmethodID zrs_method_get_name_mid = NULL;
static jmethodID zrs_class_get_name_mid = NULL;
static jmethodID zrs_get_param_types_mid = NULL;
static jmethodID zrs_get_return_type_mid = NULL;

static bool jni_desc_from_class_name(const char *name, char *out, size_t out_size, size_t *out_len) {
  if (!name || !*name || !out || out_size < 2) return false;

  static const struct { const char *name; char desc; } prim[] = {
    { "byte", 'B' }, { "char", 'C' }, { "double", 'D' }, { "float", 'F' },
    { "int", 'I' }, { "long", 'J' }, { "short", 'S' }, { "boolean", 'Z' }, { "void", 'V' }
  };
  for (size_t i = 0; i < sizeof(prim) / sizeof(prim[0]); i++) {
    if (strcmp(name, prim[i].name) != 0) continue;

    out[0] = prim[i].desc;
    out[1] = '\0';
    *out_len = 1;

    return true;
  }

  /* INFO: Class.getName() for arrays is already in JNI form, e.g. "[I" or
             "[Ljava.lang.String;"; convert dots to slashes. */
  size_t len = strlen(name);
  bool is_array = (name[0] == '[');
  size_t needed = len + (is_array ? 1 : 2) + 1; /* prefix + ';' + NUL */
  if (needed > out_size) return false;

  size_t pos = 0;
  if (!is_array) out[pos++] = 'L';
  for (size_t i = 0; i < len; i++) out[pos++] = (name[i] == '.') ? '/' : name[i];
  if (!is_array) out[pos++] = ';';
  out[pos] = '\0';
  *out_len = pos;

  return true;
}

static bool jni_sig_from_reflected_method(JNIEnv *env, jobject method, char *sig, size_t sig_size) {
  if (sig_size < 4) return false;

  size_t pos = 0;
  sig[pos++] = '(';

  jobjectArray params = (jobjectArray)(*env)->CallObjectMethod(env, method, zrs_get_param_types_mid);
  if (!params || (*env)->ExceptionCheck(env)) {
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    if (params) (*env)->DeleteLocalRef(env, params);

    return false;
  }

  jsize n = (*env)->GetArrayLength(env, params);
  for (jsize i = 0; i < n; i++) {
    if (pos + 2 >= sig_size) {
      (*env)->DeleteLocalRef(env, params);

      return false;
    }

    jobject pc = (*env)->GetObjectArrayElement(env, params, i);
    if (!pc) continue;

    jstring ns = (jstring)(*env)->CallObjectMethod(env, pc, zrs_class_get_name_mid);
    if ((*env)->ExceptionCheck(env)) {
      (*env)->ExceptionClear(env);
      if (ns) (*env)->DeleteLocalRef(env, ns);
      (*env)->DeleteLocalRef(env, pc);
      (*env)->DeleteLocalRef(env, params);

      return false;
    }
    const char *cn = ns ? (*env)->GetStringUTFChars(env, ns, NULL) : NULL;
    size_t len = 0;
    bool ok = cn && jni_desc_from_class_name(cn, sig + pos, sig_size - pos, &len);
    if (cn) (*env)->ReleaseStringUTFChars(env, ns, cn);
    (*env)->DeleteLocalRef(env, ns);
    (*env)->DeleteLocalRef(env, pc);

    if (!ok) {
      (*env)->DeleteLocalRef(env, params);

      return false;
    }
    pos += len;
  }
  (*env)->DeleteLocalRef(env, params);

  if (pos + 2 >= sig_size) return false;
  sig[pos++] = ')';

  jobject rc = (*env)->CallObjectMethod(env, method, zrs_get_return_type_mid);
  if ((*env)->ExceptionCheck(env) || !rc) {
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    if (rc) (*env)->DeleteLocalRef(env, rc);

    return false;
  }
  jstring ns = (jstring)(*env)->CallObjectMethod(env, rc, zrs_class_get_name_mid);
  if ((*env)->ExceptionCheck(env)) {
    (*env)->ExceptionClear(env);
    if (ns) (*env)->DeleteLocalRef(env, ns);
    (*env)->DeleteLocalRef(env, rc);

    return false;
  }
  const char *cn = ns ? (*env)->GetStringUTFChars(env, ns, NULL) : NULL;
  size_t len = 0;
  bool ok = cn && jni_desc_from_class_name(cn, sig + pos, sig_size - pos, &len);
  if (cn) (*env)->ReleaseStringUTFChars(env, ns, cn);
  (*env)->DeleteLocalRef(env, ns);
  (*env)->DeleteLocalRef(env, rc);
  if (!ok) return false;

  sig[pos + len] = '\0';

  return true;
}

static bool zrs_init_zygote_reflection(JNIEnv *env) {
  if (zrs_get_declared_methods_mid && zrs_method_get_name_mid &&
      zrs_class_get_name_mid && zrs_get_param_types_mid && zrs_get_return_type_mid)
    return true;

  jclass cc = (*env)->FindClass(env, "java/lang/Class");
  jclass mc = (*env)->FindClass(env, "java/lang/reflect/Method");
  if (!cc || !mc) {
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    (*env)->DeleteLocalRef(env, cc);
    (*env)->DeleteLocalRef(env, mc);

    return false;
  }

  zrs_get_declared_methods_mid = (*env)->GetMethodID(env, cc, "getDeclaredMethods", "()[Ljava/lang/reflect/Method;");
  zrs_class_get_name_mid = (*env)->GetMethodID(env, cc, "getName", "()Ljava/lang/String;");
  zrs_method_get_name_mid = (*env)->GetMethodID(env, mc, "getName", "()Ljava/lang/String;");
  zrs_get_param_types_mid = (*env)->GetMethodID(env, mc, "getParameterTypes", "()[Ljava/lang/Class;");
  zrs_get_return_type_mid = (*env)->GetMethodID(env, mc, "getReturnType", "()Ljava/lang/Class;");

  (*env)->DeleteLocalRef(env, cc);
  (*env)->DeleteLocalRef(env, mc);

  if ((*env)->ExceptionCheck(env)) {
    (*env)->ExceptionClear(env);
    zrs_get_declared_methods_mid = zrs_method_get_name_mid = zrs_class_get_name_mid = NULL;
    zrs_get_param_types_mid = zrs_get_return_type_mid = NULL;

    return false;
  }

  return zrs_get_declared_methods_mid && zrs_method_get_name_mid &&
         zrs_class_get_name_mid && zrs_get_param_types_mid && zrs_get_return_type_mid;
}

static bool hook_zygote_jni_methods(JNIEnv *env, const char *clz,
                                    JNINativeMethod *methods, int methods_count) {
  if (!can_hook_jni || !env || !clz || !methods || methods_count <= 0 || methods_count > 32) return false;
  if (!zrs_init_zygote_reflection(env)) return false;

  jclass clazz = (*env)->FindClass(env, clz);
  if (!clazz) {
    (*env)->ExceptionClear(env);

    return false;
  }

  jobjectArray declared = (jobjectArray)(*env)->CallObjectMethod(env, clazz, zrs_get_declared_methods_mid);
  if (!declared || (*env)->ExceptionCheck(env)) {
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    if (declared) (*env)->DeleteLocalRef(env, declared);
    (*env)->DeleteLocalRef(env, clazz);

    return false;
  }

  bool matched[32] = { false };

  bool any = false;
  jsize n = (*env)->GetArrayLength(env, declared);
  for (jsize i = 0; i < n; i++) {
    jobject m = (*env)->GetObjectArrayElement(env, declared, i);
    if (!m) continue;

    jstring name_str = (jstring)(*env)->CallObjectMethod(env, m, zrs_method_get_name_mid);
    if ((*env)->ExceptionCheck(env)) {
      (*env)->ExceptionClear(env);
      if (name_str) (*env)->DeleteLocalRef(env, name_str);
      (*env)->DeleteLocalRef(env, m);

      continue;
    }
    const char *name = name_str ? (*env)->GetStringUTFChars(env, name_str, NULL) : NULL;
    if (!name) {
      if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
      (*env)->DeleteLocalRef(env, name_str);
      (*env)->DeleteLocalRef(env, m);

      continue;
    }

    char sig[512];
    bool have_sig = false;
    for (int k = 0; k < methods_count; k++) {
      if (strcmp(methods[k].name, name) != 0) continue;
      if (!have_sig) {
        have_sig = jni_sig_from_reflected_method(env, m, sig, sizeof(sig));
        if (!have_sig && (*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
      }
      if (!have_sig || strcmp(methods[k].signature, sig) != 0) continue;

      void *art_method = art_method_field
        ? (void *)(*env)->GetLongField(env, m, art_method_field)
        : (void *)(*env)->FromReflectedMethod(env, m);
      void *orig = art_method ? amethod_get_data((uintptr_t)art_method) : NULL;
      if (orig) {
        stash_art_page((uintptr_t)art_method + data_offset);
        void *hook_fn = methods[k].fnPtr;
        methods[k].fnPtr = orig;
        JNINativeMethod reg = { methods[k].name, methods[k].signature, hook_fn };
        (*env)->RegisterNatives(env, clazz, &reg, 1);
        if ((*env)->ExceptionCheck(env)) {
          (*env)->ExceptionClear(env);
          methods[k].fnPtr = hook_fn;
        } else {
          LOGV("reflection-hooked %s.%s orig %p: %s", clz, name, orig, sig);
          matched[k] = true;
          any = true;
        }
      }

      break;
    }

    (*env)->ReleaseStringUTFChars(env, name_str, name);
    (*env)->DeleteLocalRef(env, name_str);
    (*env)->DeleteLocalRef(env, m);
  }

  /* INFO: Zero unmatched candidates only on success so do_hook_zygote() picks the real
             original fnPtr (and leaves methods[] intact on false for hook_jni_methods fallback). */
  if (any) {
    for (int k = 0; k < methods_count; k++) {
      if (!matched[k]) methods[k].fnPtr = NULL;
    }
  }

  (*env)->DeleteLocalRef(env, declared);
  (*env)->DeleteLocalRef(env, clazz);

  return any;
}

static void hook_jni_methods_impl(JNIEnv *env, const char *clz, JNINativeMethod *methods, int numMethods, bool stash_pages) {
  if (!can_hook_jni || !methods || numMethods <= 0) return;

  jclass clazz = (*env)->FindClass(env, clz);
  if (!clazz) {
    (*env)->ExceptionClear(env);

    memset(methods, 0, (size_t)numMethods * sizeof(JNINativeMethod));

    return;
  }

  JNINativeMethod hooks[32];
  size_t hooks_count = 0;

  for (int i = 0; i < numMethods; i++) {
    bool is_static = false;

    JNINativeMethod *nm = &methods[i];
    jmethodID mid = (*env)->GetMethodID(env, clazz, nm->name, nm->signature);
    if (!mid) {
      (*env)->ExceptionClear(env);
      mid = (*env)->GetStaticMethodID(env, clazz, nm->name, nm->signature);
      is_static = true;
    }

    if (!mid) {
      (*env)->ExceptionClear(env);
      nm->fnPtr = NULL;

      continue;
    }

    jobject method = (*env)->ToReflectedMethod(env, clazz, mid, is_static);
    if (!method) {
      (*env)->ExceptionClear(env);
      nm->fnPtr = NULL;

      continue;
    }
    jint modifier = (*env)->CallIntMethod(env, method, member_getModifiers);
    if ((*env)->ExceptionCheck(env) || (modifier & MODIFIER_NATIVE) == 0) {
      (*env)->ExceptionClear(env);
      nm->fnPtr = NULL;

      (*env)->DeleteLocalRef(env, method);

      continue;
    }

    void *art_method = amethod_from_reflected_method(env, method);
    if (stash_pages) stash_art_page((uintptr_t)art_method + data_offset);
    if (hooks_count == 32) {
      (*env)->RegisterNatives(env, clazz, hooks, (jint)hooks_count);
      hooks_count = 0;
    }
    hooks[hooks_count++] = *nm;

    void *orig = amethod_get_data((uintptr_t)art_method);
    nm->fnPtr = orig;

    LOGV("replaced %s %s orig %p: %s", clz, nm->name, orig, nm->signature);

    (*env)->DeleteLocalRef(env, method);
  }

  if (hooks_count == 0) {
    (*env)->DeleteLocalRef(env, clazz);

    return;
  }

  (*env)->RegisterNatives(env, clazz, hooks, (jint)hooks_count);
  (*env)->DeleteLocalRef(env, clazz);
}

void hook_jni_methods(JNIEnv *env, const char *clz, JNINativeMethod *methods, int numMethods) {
  hook_jni_methods_impl(env, clz, methods, numMethods, false);
}

/* INFO: JNI method hook definitions */
#include "jni_hooks.h"

/* INFO: Sync non-ReZygisk ART mutations into backup so forked children/USAPs inherit
           an up-to-date page. */
static void sync_art_pages(void) {
  if (!jni_hook_list_count) return;

  size_t pagesize = (size_t)getpagesize();

  for (size_t i = 0; i < jni_hook_list_count; i++) {
    struct jni_hook_entry *entry = &jni_hook_list[i];

    for (size_t offset = 0; offset < pagesize; offset += sizeof(uintptr_t)) {
      uintptr_t orig_val = *(uintptr_t *)(entry->orig + offset);
      uintptr_t backup_val = *(uintptr_t *)(entry->backup + offset);
      if (orig_val == backup_val) continue;

      if (backup_val && (
          backup_val == (uintptr_t)nativeForkAndSpecialize_orig ||
          backup_val == (uintptr_t)nativeSpecializeAppProcess_orig ||
          backup_val == (uintptr_t)nativeForkSystemServer_orig)) {
        continue;
      }

      *(uintptr_t *)(entry->backup + offset) = orig_val;
    }
  }
}

static void initialize_jni_hook(void) {
  jint (*get_created_java_vms)(JavaVM **, jsize, jsize *) = (jint (*)(JavaVM **, jsize, jsize *))dlsym(RTLD_DEFAULT, "JNI_GetCreatedJavaVMs");
  if (!get_created_java_vms) {
    struct maps_info *maps = parse_maps_safe("self");
    if (!maps) {
      LOGE("Failed to scan maps for plt_hook_register_v4");

      return;
    }

    for (size_t i = 0; i < maps->length; i++) {
      struct map_entry *map = &maps->maps[i];
      if (!map->path || !strstr(map->path, "/libnativehelper.so")) continue;

      /* TODO: Add RTLD_NOLOAD? */
      void *handle = dlopen(map->path, RTLD_LAZY);
      if (!handle) {
        LOGE("Failed to dlopen %s: %s", map->path, dlerror());

        break;
      }

      get_created_java_vms = (jint (*)(JavaVM **, jsize, jsize *))dlsym(handle, "JNI_GetCreatedJavaVMs");
      dlclose(handle);

      break;
    }

    free_maps(maps);

    if (!get_created_java_vms) {
      LOGE("Failed to find JNI_GetCreatedJavaVMs");

      return;
    }
  }

  JavaVM *vm = NULL;
  jsize num = 0;
  jint res = get_created_java_vms(&vm, 1, &num);
  if (res != JNI_OK || !vm) return;

  JNIEnv *env = NULL;
  res = (*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6);
  if (res != JNI_OK || !env) return;

  jclass classMember = (*env)->FindClass(env, "java/lang/reflect/Member");
  if (classMember) member_getModifiers = (*env)->GetMethodID(env, classMember, "getModifiers", "()I");

  jclass classModifier = (*env)->FindClass(env, "java/lang/reflect/Modifier");
  if (classModifier) {
    jfieldID fieldId = (*env)->GetStaticFieldID(env, classModifier, "NATIVE", "I");
    if (fieldId) MODIFIER_NATIVE = (*env)->GetStaticIntField(env, classModifier, fieldId);
  }

  (*env)->DeleteLocalRef(env, classMember);
  (*env)->DeleteLocalRef(env, classModifier);

  if (!member_getModifiers || MODIFIER_NATIVE == 0) return;

  if (!amethod_init(env)) {
    LOGE("failed to init amethod");

    return;
  }

  can_hook_jni = true;
  do_hook_zygote(env);
}

/* INFO: Module registration and API functions */
static void api_plt_hook_register(const char *regex, const char *symbol, void *fn, void **backup) {
  if (!g_ctx || !regex || !symbol || !fn) return;

  regex_t re;
  if (regcomp(&re, regex, REG_NOSUB) != 0) return;

  pthread_mutex_lock(&g_ctx->hook_info_lock);

  if (g_ctx->register_info_count >= MAX_REGISTER_INFO) {
    pthread_mutex_unlock(&g_ctx->hook_info_lock);
    regfree(&re);
    return;
  }

  char *sym_copy = strdup(symbol);
  if (!sym_copy) {
    pthread_mutex_unlock(&g_ctx->hook_info_lock);
    regfree(&re);
    return;
  }

  g_ctx->register_info[g_ctx->register_info_count].regex = re;
  g_ctx->register_info[g_ctx->register_info_count].symbol = sym_copy;
  g_ctx->register_info[g_ctx->register_info_count].callback = fn;
  g_ctx->register_info[g_ctx->register_info_count].backup = backup;
  g_ctx->register_info_count++;

  pthread_mutex_unlock(&g_ctx->hook_info_lock);
}

static void api_plt_hook_exclude(const char *regex, const char *symbol) {
  if (!g_ctx || !regex) return;

  regex_t re;
  if (regcomp(&re, regex, REG_NOSUB) != 0) return;

  pthread_mutex_lock(&g_ctx->hook_info_lock);

  if (g_ctx->ignore_info_count >= MAX_IGNORE_INFO) {
    pthread_mutex_unlock(&g_ctx->hook_info_lock);
    regfree(&re);
    return;
  }

  g_ctx->ignore_info[g_ctx->ignore_info_count].regex = re;
  g_ctx->ignore_info[g_ctx->ignore_info_count].symbol = symbol ? strdup(symbol) : NULL;
  g_ctx->ignore_info_count++;

  pthread_mutex_unlock(&g_ctx->hook_info_lock);
}

static bool api_plt_hook_commit(void) {
  if (!g_ctx || g_ctx->register_info_count == 0) return false;

  pthread_mutex_lock(&g_ctx->hook_info_lock);

  struct maps_info *map_infos = parse_maps_safe("self");
  if (!map_infos) {
    LOGE("Failed to scan maps for self");

    pthread_mutex_unlock(&g_ctx->hook_info_lock);

    return false;
  }

  bool any_failed = false;
  for (size_t i = 0; i < map_infos->length; i++) {
    struct map_entry *map = &map_infos->maps[i];
    if (map->offset != 0 || !map->is_private || !(map->perms & PROT_READ)) continue;

    for (size_t r = 0; r < g_ctx->register_info_count; r++) {
      struct register_info *reg = &g_ctx->register_info[r];
      if (regexec(&reg->regex, map->path, 0, NULL, 0) != 0) continue;

      bool ignored = false;
      for (size_t ig = 0; ig < g_ctx->ignore_info_count; ig++) {
        struct ignore_info *ign = &g_ctx->ignore_info[ig];
        if (regexec(&ign->regex, map->path, 0, NULL, 0) != 0) continue;
        if (ign->symbol && strcmp(ign->symbol, reg->symbol) != 0) continue;

        ignored = true;

        break;
      }

      if (!ignored && !plti_add_hook(&plti_ctx, map->path, reg->symbol, reg->callback, reg->backup)) {
        LOGE("Failed to register PLT hook for %s in %s", reg->symbol, map->path);

        any_failed = true;
      }
    }
  }

  free_maps(map_infos);

  /* INFO: Clear register_info and ignore_info */
  for (size_t i = 0; i < g_ctx->register_info_count; i++) {
    regfree(&g_ctx->register_info[i].regex);
    free(g_ctx->register_info[i].symbol);
  }
  g_ctx->register_info_count = 0;

  for (size_t i = 0; i < g_ctx->ignore_info_count; i++) {
    regfree(&g_ctx->ignore_info[i].regex);
    free(g_ctx->ignore_info[i].symbol);
  }
  g_ctx->ignore_info_count = 0;

  pthread_mutex_unlock(&g_ctx->hook_info_lock);

  return !any_failed;
}

static void api_plt_hook_register_v4(dev_t dev, ino_t inode, const char *symbol, void *fn, void **backup) {
  if (!g_ctx || !symbol || !fn) return;

  struct maps_info *maps = parse_maps_safe("self");
  if (!maps) {
    LOGE("Failed to scan maps for plt_hook_register_v4");

    return;
  }

  uintptr_t lib_start = 0;
  const char *lib_path = NULL;
  for (size_t i = 0; i < maps->length; i++) {
    struct map_entry *entry = &maps->maps[i];
    if (entry->dev != dev || entry->inode != inode) continue;

    lib_start = entry->start;
    lib_path = entry->path;

    break;
  }

  if (!lib_path) {
    LOGE("Failed to find library with dev %zu and inode %zu for hook %s", (size_t)dev, (size_t)inode, symbol);

    free_maps(maps);

    return;
  }

  char *lib_path_copy = strdup(lib_path);
  if (!lib_path_copy) {
    LOGE("Failed to duplicate library path for hook %s: %s", symbol, lib_path);

    free_maps(maps);

    return;
  }

  free_maps(maps);

  pthread_mutex_lock(&g_ctx->hook_info_lock);
  if (!plti_add_manual_lib(&plti_ctx, lib_path_copy, lib_start)) {
    pthread_mutex_unlock(&g_ctx->hook_info_lock);
    LOGE("Failed to add manual library for hook %s: %s", symbol, lib_path_copy);

    free(lib_path_copy);

    return;
  }

  char *symbol_copy = strdup(symbol);
  if (!symbol_copy) {
    pthread_mutex_unlock(&g_ctx->hook_info_lock);
    LOGE("Failed to duplicate symbol name for hook %s in %s", symbol, lib_path_copy);

    free(lib_path_copy);

    return;
  }

  if (!plt_hook_list_add(lib_path_copy, symbol_copy, fn, backup)) {
    pthread_mutex_unlock(&g_ctx->hook_info_lock);
    LOGE("Failed to add plt_hook entry for %s in %s", symbol, lib_path_copy);

    free(lib_path_copy);
    free(symbol_copy);

    return;
  }
  pthread_mutex_unlock(&g_ctx->hook_info_lock);
}

static void api_exempt_fd(int fd) {
  if (!g_ctx) return;

  if (FLAG_GET(g_ctx, POST_SPECIALIZE) || FLAG_GET(g_ctx, SKIP_FD_SANITIZATION)) return;
  if (!FLAG_GET(g_ctx, APP_FORK_AND_SPECIALIZE)) return;
  if (g_ctx->exempted_fds_count >= MAX_EXEMPTED_FDS) return;

  g_ctx->exempted_fds[g_ctx->exempted_fds_count++] = fd;

  return;
}

static bool api_plt_hook_commit_v4(void) {
  if (!g_ctx) return false;

  pthread_mutex_lock(&g_ctx->hook_info_lock);
  bool any_failed = false;
  for (size_t i = 0; i < plt_hook_list_count; i++) {
    struct plt_hook_entry *entry = &plt_hook_list[i];
    if (!plti_add_hook(&plti_ctx, entry->lib_path, entry->symbol, entry->new_func, entry->backup)) {
      LOGE("Failed to register plt_hook \"%s\" in %s with PLTI", entry->symbol, entry->lib_path);

      any_failed = true;
    }
  }

  if (plt_hook_list) {
    for (size_t i = 0; i < plt_hook_list_count; i++) {
      free((void *)plt_hook_list[i].lib_path);
      free((void *)plt_hook_list[i].symbol);
    }

    free(plt_hook_list);
    plt_hook_list = NULL;
    plt_hook_list_count = 0;
  }

  pthread_mutex_unlock(&g_ctx->hook_info_lock);
  return !any_failed;
}

/* INFO: Avoid common mistakes of not utilizing implementation member (impl) when calling
           any Zygisk API functions by logging that error. */
#define RZID_MAGIC ('R' + 'Z' + 'I' + 'D')
#define ENCODE_ID(id) ((void *)((size_t)(id) + RZID_MAGIC))
#define DECODE_ID(ptr) ((size_t)(ptr) - RZID_MAGIC)

static int api_connect_companion(void *id) {
  if (!g_ctx) return -1;

  if ((size_t)id < RZID_MAGIC || (size_t)id >= RZID_MAGIC + zygisk_module_length) {
    LOGE("Invalid (encoded) module id %zu", (size_t)id);

    return -1;
  }

  return rezygiskd_connect_companion(DECODE_ID(id));
}

static void api_set_option(void *id, enum rezygisk_options opt) {
  if (!g_ctx) return;

  if ((size_t)id < RZID_MAGIC || (size_t)id >= RZID_MAGIC + zygisk_module_length) {
    LOGE("Invalid (encoded) module id %zu", (size_t)id);

    return;
  }

  switch (opt) {
    case FORCE_DENYLIST_UNMOUNT: {
      FLAG_SET(g_ctx, DO_REVERT_UNMOUNT);

      break;
    }
    case DLCLOSE_MODULE_LIBRARY: {
      struct rezygisk_module *m_lib = &zygisk_modules[DECODE_ID(id)];
      m_lib->unload = true;

      break;
    }
  }
}

static int api_get_module_dir(void *id) {
  if (!g_ctx) return -1;

  if ((size_t)id < RZID_MAGIC || (size_t)id >= RZID_MAGIC + zygisk_module_length) {
    LOGE("Invalid (encoded) module id %zu", (size_t)id);

    return -1;
  }

  return rezygiskd_get_module_dir(DECODE_ID(id));
}

static uint32_t api_get_flags(void) {
  if (!g_ctx) return 0;

  return (g_ctx->info_flags & ~PRIVATE_MASK);
}

bool rezygisk_module_register(struct rezygisk_api *api, struct rezygisk_abi const *target_module) {
  if (!g_ctx || !api || !target_module || target_module->api_version > REZYGISK_API_VERSION) return false;

  LOGD("Registering module with API version %ld", target_module->api_version);

  if ((size_t)api->impl < RZID_MAGIC || (size_t)api->impl >= RZID_MAGIC + zygisk_module_length) {
    LOGE("Invalid (encoded) module id %zu", (size_t)api->impl);

    return false;
  }

  struct rezygisk_module *m = &zygisk_modules[DECODE_ID(api->impl)];
  m->abi = *target_module;
  m->api = *api;

  api->hook_jni_native_methods = hook_jni_methods;
  if (target_module->api_version >= 4) {
    api->plt_hook_register_v4 = api_plt_hook_register_v4;
    api->exempt_fd = api_exempt_fd;
    api->plt_hook_commit = api_plt_hook_commit_v4;
  } else {
    api->plt_hook_register = api_plt_hook_register;
    api->plt_hook_exclude = api_plt_hook_exclude;
    api->plt_hook_commit = api_plt_hook_commit;
  }

  api->connect_companion = api_connect_companion;
  api->set_option = api_set_option;

  if (target_module->api_version >= 2) {
    api->get_module_dir = api_get_module_dir;
    api->get_flags = api_get_flags;
  }

  return true;
}

/* INFO: Signal mask helper */
static int sigmask(int how, int signum) {
  sigset_t set;
  sigemptyset(&set);
  sigaddset(&set, signum);

  return sigprocmask(how, &set, NULL);
}

static bool load_modules_only(void);

static void rz_fork_pre(struct zygisk_context *ctx) {
  /* INFO: Do our own fork before loading any 3rd party code.
              First block SIGCHLD, unblock after original fork is done.
  */
  sigmask(SIG_BLOCK, SIGCHLD);
  ctx->pid = new_fork();
  if (ctx->pid != 0 || FLAG_GET(ctx, SKIP_FD_SANITIZATION)) return;

  /* INFO: Record all open fds */
  DIR *dir = opendir("/proc/self/fd");
  if (!dir) {
    PLOGE("Failed to open /proc/self/fd");

    return;
  }

  int dfd = dirfd(dir);
  struct dirent *entry;
  while ((entry = readdir(dir))) {
    int fd = parse_int(entry->d_name);
    if (fd == -1 || fd == dfd) continue;

    if (fd >= MAX_FD_SIZE) continue;

    FD_ALLOW(ctx, fd);
  }

  /* INFO: The dirfd should not be allowed */
  if (dfd >= 0 && dfd < MAX_FD_SIZE) FD_DISALLOW(ctx, dfd);

  closedir(dir);

  ctx->fds_recorded = true;
}

static void mark_fds_allowed(struct zygisk_context *ctx, JNIEnv *env, jintArray fdsArray) {
  if (!fdsArray) return;

  jint *arr = (*env)->GetIntArrayElements(env, fdsArray, NULL);
  if (!arr) {
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    return;
  }

  jint len = (*env)->GetArrayLength(env, fdsArray);

  for (jint i = 0; i < len; ++i) {
    int fd = arr[i];
    if (fd >= 0 && fd < MAX_FD_SIZE) FD_ALLOW(ctx, fd);
  }

  (*env)->ReleaseIntArrayElements(env, fdsArray, arr, JNI_ABORT);
}

static void rz_sanitize_fds(struct zygisk_context *ctx) {
  if (FLAG_GET(ctx, SKIP_FD_SANITIZATION)) return;

  if (FLAG_GET(ctx, APP_FORK_AND_SPECIALIZE)) {
    jintArray fdsToIgnore = ctx->args.app->fds_to_ignore ? *ctx->args.app->fds_to_ignore : NULL;
    mark_fds_allowed(ctx, ctx->env, fdsToIgnore);

    if (ctx->exempted_fds_count > 0) {
      jint len = fdsToIgnore ? (*ctx->env)->GetArrayLength(ctx->env, fdsToIgnore) : 0;
      jintArray newArray = (*ctx->env)->NewIntArray(ctx->env, (jsize)(len + ctx->exempted_fds_count));
      if (newArray) {
        if (fdsToIgnore && len > 0) {
          jint *arr = (*ctx->env)->GetIntArrayElements(ctx->env, fdsToIgnore, NULL);
          if (!arr) {
            if ((*ctx->env)->ExceptionCheck(ctx->env)) (*ctx->env)->ExceptionClear(ctx->env);
            (*ctx->env)->DeleteLocalRef(ctx->env, newArray);

            for (size_t i = 0; i < ctx->exempted_fds_count; i++) {
              int efd = ctx->exempted_fds[i];
              if (efd >= 0 && efd < MAX_FD_SIZE) FD_ALLOW(ctx, efd);
            }

            goto skip_exempt;
          }

          (*ctx->env)->SetIntArrayRegion(ctx->env, newArray, 0, len, arr);
          (*ctx->env)->ReleaseIntArrayElements(ctx->env, fdsToIgnore, arr, JNI_ABORT);
          (*ctx->env)->DeleteLocalRef(ctx->env, fdsToIgnore);
        }

        (*ctx->env)->SetIntArrayRegion(ctx->env, newArray, len, (jsize)ctx->exempted_fds_count, ctx->exempted_fds);
        for (size_t i = 0; i < ctx->exempted_fds_count; i++) {
          int fd = ctx->exempted_fds[i];
          if (fd >= 0 && fd < MAX_FD_SIZE) FD_ALLOW(ctx, fd);
        }

        if (ctx->args.app->fds_to_ignore) *ctx->args.app->fds_to_ignore = newArray;
        FLAG_SET(ctx, SKIP_FD_SANITIZATION);
      }
    }
  }

  skip_exempt:
  if (ctx->pid != 0) return;

  /* INFO: Without a snapshot of the fds taken before specialization every fd would look
             forbidden; never sanitize blindly. */
  if (!ctx->fds_recorded) {
    LOGW("fd snapshot missing, skipping fd sanitization");

    return;
  }

  /* INFO: Close all forbidden fds to prevent crashing */
  DIR *dir = opendir("/proc/self/fd");
  if (!dir) {
    PLOGE("Failed to open /proc/self/fd");

    return;
  }

  int dfd = dirfd(dir);
  fdsan_set_fn fdsan_set = NULL;
  int prev_fdsan = fdsan_suppress(&fdsan_set);
  struct dirent *entry;
  while ((entry = readdir(dir))) {
    int fd = parse_int(entry->d_name);
    if (fd < 0 || fd >= MAX_FD_SIZE || fd == dfd || FD_IS_ALLOWED(ctx, fd)) continue;

    close(fd);

    LOGW("Closed leaked fd: %d", fd);
  }
  fdsan_restore(fdsan_set, prev_fdsan);

  closedir(dir);
}

static void rz_fork_post(struct zygisk_context *ctx __attribute__((unused))) {
  sigmask(SIG_UNBLOCK, SIGCHLD);
  g_ctx = NULL;
}

static bool load_modules_only(void) {
  struct zygisk_modules ms;
  if (!rezygiskd_read_modules(&ms)) {
    LOGE("Failed to read modules from ReZygiskd");

    return false;
  }

  free(zygisk_modules);
  zygisk_modules = NULL;
  zygisk_module_length = 0;

  if (ms.modules_count == 0) {
    free_modules(&ms);

    return true;
  }

  zygisk_modules = (struct rezygisk_module *)calloc(ms.modules_count, sizeof(struct rezygisk_module));
  if (!zygisk_modules) {
    LOGE("Failed to allocate memory for modules");

    free_modules(&ms);

    return false;
  }

  for (size_t i = 0; i < ms.modules_count; i++) {
    const char *lib_path = ms.modules[i];

    if (!csoloader_load(&zygisk_modules[zygisk_module_length].lib, lib_path)) {
      LOGE("Failed to load module [%s]", lib_path);

      /* INFO: Pass zygisk_module_length (current aligned daemon index after prior removals). */
      rezygiskd_remove_module(zygisk_module_length);

      continue;
    }

    void *entry = csoloader_get_symbol(&zygisk_modules[zygisk_module_length].lib, "zygisk_module_entry");
    if (!entry) {
      LOGE("Failed to find entry point in module [%s]", lib_path);

      csoloader_unload(&zygisk_modules[zygisk_module_length].lib);

      rezygiskd_remove_module(zygisk_module_length);

      continue;
    }

    zygisk_modules[zygisk_module_length].api.register_module = rezygisk_module_register;
    zygisk_modules[zygisk_module_length].api.impl = ENCODE_ID((void *)zygisk_module_length);
    zygisk_modules[zygisk_module_length].zygisk_module_entry = (void (*)(void *, void *))entry;

    LOGD("Loaded module [%s]. Entry: %p", lib_path, entry);

    zygisk_modules[zygisk_module_length].unload = false;
    zygisk_module_length++;
  }

  free_modules(&ms);

  return true;
}

static void rz_run_modules_pre(struct zygisk_context *ctx) {
  for (size_t i = 0; i < zygisk_module_length; i++) {
    rz_module_call_on_load(&zygisk_modules[i], ctx->env);

    if (FLAG_GET(ctx, APP_SPECIALIZE)) rz_module_call_pre_app_specialize(&zygisk_modules[i], ctx->args.app);
    else if (FLAG_GET(ctx, SERVER_FORK_AND_SPECIALIZE)) rz_module_call_pre_server_specialize(&zygisk_modules[i], ctx->args.server);
  }
}

static void rz_run_modules_post(struct zygisk_context *ctx) {
  FLAG_SET(ctx, POST_SPECIALIZE);

  size_t modules_unloaded = 0;
  for (size_t i = 0; i < zygisk_module_length; i++) {
    struct rezygisk_module *m = &zygisk_modules[i];

    if (FLAG_GET(ctx, APP_SPECIALIZE)) rz_module_call_post_app_specialize(m, ctx->args.app);
    else if (FLAG_GET(ctx, SERVER_FORK_AND_SPECIALIZE)) rz_module_call_post_server_specialize(m, ctx->args.server);

    if (!m->unload) {
      LOGD("Abandoning module library at %p", &m->lib);

      csoloader_abandon(&m->lib);

      continue;
    }

    if (!csoloader_unload(&m->lib)) {
      LOGE("Failed to unload module library");

      continue;
    }

    modules_unloaded++;
  }

  (void)modules_unloaded;
  if (zygisk_module_length > 0)
    LOGD("Modules unloaded: %zu/%zu", modules_unloaded, zygisk_module_length);
}

static void rz_app_specialize_pre(struct zygisk_context *ctx) {
  FLAG_SET(ctx, APP_SPECIALIZE);

  /* INFO: Isolated services have different UIDs than the main apps. Because
              numerous root implementations base themselves in the UID of the
              app, we need to ensure that the UID sent to ReZygiskd to search
              is the app's and not the isolated service, or else it will be
              able to bypass DenyList.

           All apps, and isolated processes, of *third-party* applications will
             have their app_data_dir set. The system applications might not have
             one, however it is unlikely they will create an isolated process,
             and even if so, it should not impact in detections, performance or
             any area.
  */
  uid_t uid = *ctx->args.app->uid;
  if (IS_ISOLATED_SERVICE(uid) && ctx->args.app->app_data_dir && *ctx->args.app->app_data_dir) {
    /* INFO: If the app is an isolated service, we use the UID of the
               app's process data directory, which is the UID of the
               app itself, which root implementations actually use.
    */
    const char *data_dir = (*ctx->env)->GetStringUTFChars(ctx->env, *ctx->args.app->app_data_dir, NULL);
    if (data_dir) {
      struct stat st;
      if (stat(data_dir, &st) == 0) {
        uid = st.st_uid;
        LOGD("Isolated service being related to UID %d, app data dir: %s", uid, data_dir);
      } else {
        PLOGE("Failed to stat app data directory [%s]", data_dir);
      }

      (*ctx->env)->ReleaseStringUTFChars(ctx->env, *ctx->args.app->app_data_dir, data_dir);
    } else {
      LOGE("Failed to get app data directory");
    }
  }

  ctx->info_flags = rezygiskd_get_process_flags(uid, ctx->process ? ctx->process : "");

  if ((ctx->info_flags & PROCESS_IS_MANAGER) == PROCESS_IS_MANAGER) {
    LOGD("Manager process detected. Notifying that Zygisk has been enabled.");


    /* INFO: This environment variable is related to Magisk Zygisk/Manager. It
               it used by Magisk's Zygisk to communicate to Magisk Manager whether
               Zygisk is working or not, allowing Zygisk modules to both work properly
               and for the manager to mark Zygisk as enabled.

             However, to enhance capabilities of root managers, it is also set for
               any other supported manager, so that, if they wish, they can recognize
               if Zygisk is enabled.
    */
    setenv("ZYGISK_ENABLED", "1", 1);
  }

  /* INFO: Modules only have two "start off" points from Zygisk, preSpecialize and
             postSpecialize. In preSpecialize, the process still has privileged
             permissions, and therefore can execute mount/umount/setns functions.
             If we update the mount namespace AFTER executing them, any mounts made
             will be lost, and the process will not have access to them anymore.

           In postSpecialize, while still could have its mounts modified with the
             assistance of a Zygisk companion, it will already have the mount
             namespace switched by then, so there won't be issues.

           Knowing this, we update the mns before execution, so that they can still
             make changes to mounts in DenyListed processes without being reverted.
  */
  bool in_denylist = (ctx->info_flags & PROCESS_ON_DENYLIST) == PROCESS_ON_DENYLIST;
  if (in_denylist) {
    FLAG_SET(ctx, DO_REVERT_UNMOUNT);
    update_mnt_ns(Clean, false);
  }

  /* INFO: Executed after setns to ensure a module can update the mounts of an
              application without worrying about it being overwritten by setns.
  */
  rz_run_modules_pre(ctx);

  /* INFO: The modules may request that although the process is NOT in
              the DenyList, it has its mount namespace switched to the clean
              one.

              So to ensure this behavior happens, we must also check after the
              modules are loaded and executed, so that the modules can have
              the chance to request it.
  */
  if (!in_denylist && FLAG_GET(ctx, DO_REVERT_UNMOUNT))
    update_mnt_ns(Clean, false);
}

static void rz_app_specialize_post(struct zygisk_context *ctx) {
  rz_run_modules_post(ctx);

  /* INFO: Allow the process name string to be released */
  if (ctx->process && ctx->args.app->nice_name && *ctx->args.app->nice_name) {
    (*ctx->env)->ReleaseStringUTFChars(ctx->env, *ctx->args.app->nice_name, ctx->process);
    ctx->process = NULL;
  }
  g_ctx = NULL;
}

static void rz_nativeSpecializeAppProcess_pre(struct zygisk_context *ctx) {
  if (ctx->args.app->nice_name && *ctx->args.app->nice_name) {
    ctx->process = (*ctx->env)->GetStringUTFChars(ctx->env, *ctx->args.app->nice_name, NULL);
  }
  LOGV("pre specialize [%s]", ctx->process ? ctx->process : "");

  FLAG_SET(ctx, SKIP_FD_SANITIZATION);
  rz_app_specialize_pre(ctx);
}

static void rz_nativeSpecializeAppProcess_post(struct zygisk_context *ctx) {
  LOGV("post specialize [%s]", ctx->process ? ctx->process : "");
  rz_app_specialize_post(ctx);
}

static void rz_nativeForkSystemServer_pre(struct zygisk_context *ctx) {
  LOGV("pre forkSystemServer");
  FLAG_SET(ctx, SERVER_FORK_AND_SPECIALIZE);

  rz_fork_pre(ctx);
  if (!is_zygote_child(ctx)) return;

  rz_run_modules_pre(ctx);

  rz_sanitize_fds(ctx);
}

static void rz_nativeForkSystemServer_post(struct zygisk_context *ctx) {
  if (ctx->pid == 0) {
    LOGV("post forkSystemServer");

    rz_run_modules_post(ctx);
  }

  rz_fork_post(ctx);
}

static void rz_nativeForkAndSpecialize_pre(struct zygisk_context *ctx) {
  FLAG_SET(ctx, APP_FORK_AND_SPECIALIZE);

  rz_fork_pre(ctx);
  if (!is_zygote_child(ctx)) return;

  if (ctx->args.app->nice_name && *ctx->args.app->nice_name) {
    ctx->process = (*ctx->env)->GetStringUTFChars(ctx->env, *ctx->args.app->nice_name, NULL);
  }
  LOGV("pre forkAndSpecialize [%s]", ctx->process ? ctx->process : "");

  rz_app_specialize_pre(ctx);
  rz_sanitize_fds(ctx);
}

static void rz_nativeForkAndSpecialize_post(struct zygisk_context *ctx) {
  if (ctx->pid == 0) {
    LOGV("post forkAndSpecialize [%s]", ctx->process ? ctx->process : "");
    rz_app_specialize_post(ctx);
  } else if (ctx->process && ctx->args.app->nice_name && *ctx->args.app->nice_name) {
    (*ctx->env)->ReleaseStringUTFChars(ctx->env, *ctx->args.app->nice_name, ctx->process);
    ctx->process = NULL;
  }

  rz_fork_post(ctx);
}

static void rz_init(struct zygisk_context *ctx, JNIEnv *env, void *args) {
  memset(ctx, 0, sizeof(struct zygisk_context));

  ctx->env = env;
  ctx->args.ptr = args;
  ctx->pid = -1;
  pthread_mutex_init(&ctx->hook_info_lock, NULL);

  g_ctx = ctx;
}

static void rz_cleanup(struct zygisk_context *ctx) {
  g_ctx = NULL;

  if (!is_zygote_child(ctx)) return;

  should_unmap_zygisk = true;

  /* INFO: Restore all ART pages that were stashed by ReZygisk before restoring the JNI hooks. */
  sync_art_pages();

  if (art_stash_failed) {
    LOGE("One or more ART pages failed to stash; keeping libzygisk mapped");
    should_unmap_zygisk = false;
  }

  if (jni_hook_list) {
    size_t pagesize = (size_t)getpagesize();

    for (size_t i = 0; i < jni_hook_list_count; i++) {
      if (mremap((void *)jni_hook_list[i].backup, pagesize, pagesize, MREMAP_FIXED | MREMAP_MAYMOVE, (void *)jni_hook_list[i].orig) == MAP_FAILED) {
        PLOGE("Failed to restore stashed ART page");

        should_unmap_zygisk = false;
      }
    }

    free(jni_hook_list);
    jni_hook_list = NULL;
    jni_hook_list_count = 0;
  }

  for (size_t i = 0; i < ctx->register_info_count; i++) {
    regfree(&ctx->register_info[i].regex);
    free(ctx->register_info[i].symbol);
  }
  ctx->register_info_count = 0;

  for (size_t i = 0; i < ctx->ignore_info_count; i++) {
    regfree(&ctx->ignore_info[i].regex);
    free(ctx->ignore_info[i].symbol);
  }
  ctx->ignore_info_count = 0;

  if (plt_hook_list) {
    for (size_t i = 0; i < plt_hook_list_count; i++) {
      free((void *)plt_hook_list[i].lib_path);
      free((void *)plt_hook_list[i].symbol);
    }

    free(plt_hook_list);
    plt_hook_list = NULL;
    plt_hook_list_count = 0;
  }

  /* INFO: Strip out all API function pointers */
  for (size_t i = 0; i < zygisk_module_length; i++) {
    memset(&zygisk_modules[i], 0, sizeof(zygisk_modules[i]));
  }

  enable_unloader = true;
  pthread_mutex_destroy(&ctx->hook_info_lock);
}

/* INFO: PLT hook commit helper */

static bool hook_register(const char *lib_name, const char *symbol, bool is_prefix, void *new_func, void **backup) {
  if (!(is_prefix ? plti_add_hook_by_prefix : plti_add_hook)(&plti_ctx, lib_name, symbol, new_func, backup)) {
    LOGE("Failed to register plt_hook \"%s\" with PLTI", symbol);

    return false;
  }

  LOGD("Registered plt_hook for symbol \"%s\" in library \"%s\"", symbol, lib_name);

  return true;
}

static bool hook_unregister(const char *lib_name, const char *symbol, bool is_prefix, void **backup) {
  if (!(is_prefix ? plti_remove_hook_by_prefix : plti_remove_hook)(&plti_ctx, lib_name, symbol, backup)) {
    LOGE("Failed to unregister plt_hook \"%s\" with PLTI", symbol);

    return false;
  }

  LOGD("Unregistered plt_hook for symbol \"%s\" in library \"%s\"", symbol, lib_name);

  return true;
}

#define PLT_HOOK_REGISTER_SYM(LIB, SYM, NAME, IS_PREFIX)                       \
  hook_register(LIB, SYM, IS_PREFIX, (void *)new_##NAME, (void **)&old_##NAME)

#define PLT_HOOK_REGISTER(LIB, SYM, IS_PREFIX)     \
  PLT_HOOK_REGISTER_SYM(LIB, #SYM, SYM, IS_PREFIX)

#define PLT_HOOK_UNREGISTER_SYM(LIB, SYM, NAME, IS_PREFIX)   \
  hook_unregister(LIB, SYM, IS_PREFIX, (void **)&old_##NAME)

#define PLT_HOOK_UNREGISTER(LIB, SYM, IS_PREFIX)     \
  PLT_HOOK_UNREGISTER_SYM(LIB, #SYM, SYM, IS_PREFIX)

void hook_functions(void) {
  plti_init(&plti_ctx);

  plti_add_lib(&plti_ctx, "libandroid_runtime.so");

  PLT_HOOK_REGISTER("libandroid_runtime.so", fork, false);
  PLT_HOOK_REGISTER("libandroid_runtime.so", strdup, false);
  PLT_HOOK_REGISTER("libandroid_runtime.so", property_get, false);

  if (!PLT_HOOK_REGISTER("libandroid_runtime.so", _ZNK18FileDescriptorInfo14ReopenOrDetach, true))
    PLT_HOOK_REGISTER("libandroid_runtime.so", _ZNK18FileDescriptorInfo10ReopenFile, true);
}

static void hook_unloader(void) {
  static bool unloader_done = false;
  if (unloader_done) return;

  if (!plti_add_lib(&plti_ctx, "libart.so")) {
    LOGE("Failed to add libart.so to PLTI");

    return;
  }

  unloader_done = true;

  PLT_HOOK_REGISTER("libart.so", pthread_attr_setstacksize, false);

  PLT_HOOK_UNREGISTER("libandroid_runtime.so", property_get, false);

  /* INFO: Load modules early on (before system server fork) to spread through all Zygotes */
  if (!load_modules_only()) {
    LOGE("Failed to load modules in hook_unloader");
  }

  LOGD("ReZygisk unloader hooked successfully");
}

static bool unhook_functions(void) {
  bool ok = true;
  ok &= PLT_HOOK_UNREGISTER("libandroid_runtime.so", fork, false);
  ok &= PLT_HOOK_UNREGISTER("libandroid_runtime.so", strdup, false);
  if (old__ZNK18FileDescriptorInfo14ReopenOrDetach)
    ok &= PLT_HOOK_UNREGISTER("libandroid_runtime.so", _ZNK18FileDescriptorInfo14ReopenOrDetach, true);
  else if (old__ZNK18FileDescriptorInfo10ReopenFile)
    ok &= PLT_HOOK_UNREGISTER("libandroid_runtime.so", _ZNK18FileDescriptorInfo10ReopenFile, true);
  else
    LOGW("Neither ReopenOrDetach nor ReopenFile was hooked; skipping unregister");
  ok &= PLT_HOOK_UNREGISTER("libart.so", pthread_attr_setstacksize, false);
  return ok;
}
