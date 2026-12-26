/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * HyperOS runtime for the ReZygisk ZN loader. Independent implementation of
 * the HyperOS Runtime API contract, modeled on the behavior of ZNNext's
 * loader/src/hyos (GPL-3.0-or-later) by VeryBaaad.
 *
 * Hooks applied in /system_ext/bin/hyos_spawner:
 *   - fork(): marks the first app child via PLT hook (pthread_atfork fallback);
 *   - selinux_android_setcontext(): delivers onAppSpecialized after the app
 *     context is applied, via PLT hook with an inline-hook fallback;
 *   - pthread_setname_np(): captures the real process name in the app child.
 */

#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/socket.h>
#include <sys/time.h>
#include "zn_paths.h"
#include "daemon.h"

#define LOG_TAG "zygisk-zn64"
#include "logging.h"

#include "hyos_runtime.h"
#include "inline_hook.h"
#include "plti.h"

#define HYOS_MAX_MODULES 4
#define HYOS_SPAWNER "/system_ext/bin/hyos_spawner"

typedef int (*setcontext_fn)(uid_t uid, int is_system_server, const char *se_info, const char *pkg_name);
typedef pid_t (*fork_fn)(void);
typedef int (*setname_fn)(pthread_t thread, const char *name);

struct hyos_state {
  int active;
  int module_count;
  struct ZygiskNextHyosModule modules[HYOS_MAX_MODULES];

  int in_child;
  int fired;
  int hooks_installed;
  int name_ready;

  pid_t spawner_pid;
  pid_t child_pid;

  char captured_name[256];

  fork_fn orig_fork;
  setcontext_fn orig_setcontext;
  setname_fn orig_setname;

  uintptr_t spawner_base;
  struct plti plti;
};

static struct hyos_state g_state;

static const struct ZygiskNextRuntime *runtime_ptr(void);

/* --- image lookup ----------------------------------------------------- */

static void find_spawner_image(void) {
  struct hyos_state *s = &g_state;
  FILE *maps = fopen("/proc/self/maps", "re");
  if (!maps) return;

  char line[512];
  while (fgets(line, sizeof(line), maps)) {
    uintptr_t start = 0, end = 0, offset = 0;
    char path[256] = { 0 };

    if (sscanf(line, "%lx-%lx %*s %lx %*s %*s %255[^\n]", &start, &end, &offset, path) < 4) continue;
    if (offset != 0) continue;
    const char *slash = strrchr(path, '/');
    const char *base = slash ? slash + 1 : path;
    if (strcmp(base, "hyos_spawner") != 0) continue;

    s->spawner_base = start;
    LOGI("hyos: spawner image %s base %p", path, (void *)start);

    break;
  }

  fclose(maps);
}


/* --- companion broker ---------------------------------------------------
 * App children cannot reach the daemon, and SELinux also forbids them writing to
 * spawner-owned sockets. What they CAN use is memory inherited from the spawner:
 * a MAP_SHARED request table + futex. The child opens its own abstract listener,
 * posts a request, the broker thread (root, daemon-reachable) asks the daemon to
 * connect to that listener and hand the connection to the module companion. */

#include <stdatomic.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <limits.h>
#include <stdlib.h>
#include <linux/futex.h>
#include <sys/un.h>
#include <poll.h>
#include <time.h>

#define BRK_SLOTS 16

struct brk_slot {
  _Atomic uint32_t state; /* 0 free, 1 filling, 2 requested, 5 working, 3 ok, 4 failed */
  _Atomic uint32_t owner; /* pid of the child holding the slot (untrusted, only used to reclaim) */
  char id[96];
};

struct brk_shm {
  _Atomic uint32_t kick;
  uint32_t pad;
  struct brk_slot slots[BRK_SLOTS];
};

static struct brk_shm *g_brk;
static pthread_mutex_t g_brk_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_broker_work_lock = PTHREAD_MUTEX_INITIALIZER;

static long fx(_Atomic uint32_t *addr, int op, uint32_t val, const struct timespec *ts) {
  return syscall(SYS_futex, addr, op, val, ts, NULL, 0);
}

static void brk_name(char *out, size_t n, pid_t pid, int slot) {
  snprintf(out, n, "znt.app.%d.%d", (int)pid, slot);
}

/* INFO: A child that dies (or misbehaves) while holding a slot would leak it for the whole
           spawner (16 slots are shared by every child). Reclaim dead-owner results (3/4)
           immediately, and any non-free slot stuck for >= 3 sweeps (~6 s). */
static void broker_sweep(struct brk_shm *m, uint8_t *stale) {
  for (int i = 0; i < BRK_SLOTS; i++) {
    uint32_t st = atomic_load(&m->slots[i].state);

    if (st == 2) {
      /* Requested but not picked up: only the owner can be stuck here. If it died,
         reclaim the slot instead of losing it for the lifetime of the spawner. */
      pid_t owner = (pid_t)atomic_load(&m->slots[i].owner);
      if (owner <= 1 || (kill(owner, 0) == -1 && errno == ESRCH)) {
        atomic_compare_exchange_strong(&m->slots[i].state, &st, 0);
      }
      stale[i] = 0;
      continue;
    }
    if (st == 0) {
      stale[i] = 0;
      continue;
    }

    if (st == 3 || st == 4) {
      pid_t owner = (pid_t)atomic_load(&m->slots[i].owner);
      if (owner <= 1 || (kill(owner, 0) == -1 && errno == ESRCH)) {
        atomic_compare_exchange_strong(&m->slots[i].state, &st, 0);
        stale[i] = 0;
        continue;
      }
    }

    if (++stale[i] >= 3) {
      atomic_compare_exchange_strong(&m->slots[i].state, &st, 0);
      stale[i] = 0;
    }
  }
}

static void *broker_thread(void *arg) {
  struct brk_shm *m = arg;
  uint8_t stale[BRK_SLOTS] = { 0 };
  struct timespec last_sweep;
  clock_gettime(CLOCK_MONOTONIC, &last_sweep);

  for (;;) {
    uint32_t k = atomic_load(&m->kick);

    pthread_mutex_lock(&g_broker_work_lock);
    for (int i = 0; i < BRK_SLOTS; i++) {
      uint32_t exp = 2;
      if (!atomic_compare_exchange_strong(&m->slots[i].state, &exp, 5)) continue;

      /* INFO: The table is writable by the app child: work on a private, terminated copy. */
      char req[sizeof(m->slots[i].id)];
      memcpy(req, (const void *)m->slots[i].id, sizeof(req));
      req[sizeof(req) - 1] = '\0';

      /* INFO: pid is encoded by the child in id as "<pid>:<id>". */
      char *colon = strchr(req, ':');
      char name[64];
      bool ok = false;
      if (colon) {
        *colon = '\0';
        char *end = NULL;
        long npid = strtol(req, &end, 10);
        if (end != req && *end == '\0' && npid > 1 && npid <= INT_MAX) {
          brk_name(name, sizeof(name), (pid_t)npid, i);
          pthread_mutex_unlock(&g_broker_work_lock);
          ok = rezygiskd_zn_companion_connect(colon + 1, name);
          pthread_mutex_lock(&g_broker_work_lock);
        }
      }

      /* INFO: 6 = the child gave up while we were working: we own the slot release. */
      uint32_t working = 5;
      if (!atomic_compare_exchange_strong(&m->slots[i].state, &working, ok ? 3 : 4))
        atomic_store(&m->slots[i].state, 0);
      else
        fx(&m->slots[i].state, FUTEX_WAKE, 1, NULL);
    }

    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    long since_ms = (now.tv_sec - last_sweep.tv_sec) * 1000 +
                    (now.tv_nsec - last_sweep.tv_nsec) / 1000000;
    if (since_ms >= 2000) {
      broker_sweep(m, stale);
      last_sweep = now;
    }
    pthread_mutex_unlock(&g_broker_work_lock);

    struct timespec to = { .tv_sec = 2, .tv_nsec = 0 };
    fx(&m->kick, FUTEX_WAIT, k, &to);
  }

  return NULL;
}

static void broker_start(void) {
  void *mem = mmap(NULL, sizeof(struct brk_shm), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  if (mem == MAP_FAILED) {
    LOGW("hyos: broker mmap failed");
    return;
  }

  pthread_t t;
  if (pthread_create(&t, NULL, broker_thread, mem) != 0) {
    LOGW("hyos: broker thread failed");
    munmap(mem, sizeof(struct brk_shm));
    return;
  }
  pthread_detach(t);
  g_brk = mem;
  LOGI("hyos: companion broker up");
}

/* INFO: In an app child the shared request table shows up in /proc/self/maps as
           "/dev/zero (deleted)" (a detectable residue). Once the process has made its companion
           connections it is no longer needed there, so drop this process's mapping (the spawner
           keeps its own). */
void zn_hyos_broker_release(void) {
  pthread_mutex_lock(&g_brk_lock);
  if (g_brk != NULL) {
    munmap(g_brk, sizeof(struct brk_shm));
    g_brk = NULL;
  }
  pthread_mutex_unlock(&g_brk_lock);
}

int zn_hyos_broker_connect(const char *id) {
  if (!id || strlen(id) > 60) return -1;

  pthread_mutex_lock(&g_brk_lock);
  struct brk_shm *m = g_brk;
  if (!m) {
    pthread_mutex_unlock(&g_brk_lock);
    return -1;
  }

  int slot = -1;
  for (int i = 0; i < BRK_SLOTS; i++) {
    uint32_t exp = 0;
    if (atomic_compare_exchange_strong(&m->slots[i].state, &exp, 1)) { slot = i; break; }
  }
  if (slot < 0) {
    pthread_mutex_unlock(&g_brk_lock);
    return -1;
  }

  struct brk_slot *sl = &m->slots[slot];
  pid_t pid = getpid();
  atomic_store(&sl->owner, (uint32_t)pid);

  int ls = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (ls == -1) {
    uint32_t e = 1;
    atomic_compare_exchange_strong(&sl->state, &e, 0);
    pthread_mutex_unlock(&g_brk_lock);
    return -1;
  }

  char name[64];
  brk_name(name, sizeof(name), pid, slot);
  struct sockaddr_un a;
  memset(&a, 0, sizeof(a));
  a.sun_family = AF_UNIX;
  memcpy(a.sun_path + 1, name, strlen(name));
  socklen_t al = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + strlen(name));

  if (bind(ls, (struct sockaddr *)&a, al) == -1 || listen(ls, 4) == -1) {
    LOGW("hyos: broker listener %s failed: %d", name, errno);
    close(ls);
    uint32_t e = 1;
    atomic_compare_exchange_strong(&sl->state, &e, 0);
    pthread_mutex_unlock(&g_brk_lock);
    return -1;
  }

  snprintf(sl->id, sizeof(sl->id), "%d:%s", (int)pid, id);
  uint32_t filling = 1;
  if (!atomic_compare_exchange_strong(&sl->state, &filling, 2)) {
    close(ls);
    pthread_mutex_unlock(&g_brk_lock);
    return -1;
  }
  atomic_fetch_add(&m->kick, 1);
  fx(&m->kick, FUTEX_WAKE, 1, NULL);

  struct timespec t0;
  clock_gettime(CLOCK_MONOTONIC, &t0);
  uint32_t st;
  while ((st = atomic_load(&sl->state)) == 2 || st == 5) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    long ms = (now.tv_sec - t0.tv_sec) * 1000 + (now.tv_nsec - t0.tv_nsec) / 1000000;
    if (ms >= 3000) break;
    struct timespec to = { .tv_sec = 0, .tv_nsec = 50 * 1000000 };
    fx(&sl->state, FUTEX_WAIT, st, &to);
  }

  if (st == 2 || st == 5) {
    /* INFO: Timed out. Withdraw if not yet picked up; otherwise hand slot release to the broker. */
    uint32_t e = 2;
    if (atomic_compare_exchange_strong(&sl->state, &e, 0)) {
      close(ls);
      pthread_mutex_unlock(&g_brk_lock);
      return -1;
    }
    e = 5;
    if (atomic_compare_exchange_strong(&sl->state, &e, 6)) {
      close(ls);
      pthread_mutex_unlock(&g_brk_lock);
      return -1;
    }
    st = atomic_load(&sl->state); /* finished meanwhile: 3 or 4 */
  }

  int fd = -1;
  if (st == 3) {
    struct timespec at0;
    clock_gettime(CLOCK_MONOTONIC, &at0);
    for (;;) {
      struct timespec now;
      clock_gettime(CLOCK_MONOTONIC, &now);
      long elapsed = (now.tv_sec - at0.tv_sec) * 1000 + (now.tv_nsec - at0.tv_nsec) / 1000000;
      long rem = 2000 - elapsed;
      if (rem <= 0) break;

      struct pollfd pfd = { .fd = ls, .events = POLLIN };
      int pret = poll(&pfd, 1, (int)rem);
      if (pret == -1) {
        if (errno == EINTR) continue;
        break;
      }
      if (pret == 0) break;

      int cfd = accept4(ls, NULL, NULL, SOCK_CLOEXEC);
      if (cfd < 0) {
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
        break;
      }
      struct ucred cred;
      socklen_t cl = sizeof(cred);
      if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &cl) == 0 && cred.uid == 0) {
        fd = cfd;
        break;
      }
      close(cfd);
    }
  }
  close(ls);

  /* Only clear the slot if it still holds our terminal state (never clobber a reclaimed slot). */
  if (st == 3 || st == 4) {
    atomic_compare_exchange_strong(&sl->state, &st, 0);
  }
  pthread_mutex_unlock(&g_brk_lock);

  return fd;
}

/* --- child state ------------------------------------------------------ */

static void on_fork_child_state(void) {
  struct hyos_state *s = &g_state;
  pid_t self = getpid();
  pid_t previous = s->child_pid;

  s->child_pid = self;
  s->active = 0;

  if (previous == self) return;

  if ((previous != 0 && previous != s->spawner_pid) || s->fired) {
    s->in_child = 0;
    s->fired = 1;
    s->name_ready = 0;
    s->captured_name[0] = '\0';

    return;
  }

  s->in_child = 1;
  s->fired = 0;
  s->name_ready = 0;
  s->captured_name[0] = '\0';
}

static void atfork_prepare(void) {
  pthread_mutex_lock(&g_broker_work_lock);
}

static void atfork_parent(void) {
  pthread_mutex_unlock(&g_broker_work_lock);
}

static void atfork_child(void) {
  pthread_mutex_init(&g_broker_work_lock, NULL);
  pthread_mutex_init(&g_brk_lock, NULL);
  on_fork_child_state();
  if (g_brk && (!g_state.in_child || !g_state.hooks_installed || !g_state.orig_setcontext)) {
    munmap(g_brk, sizeof(struct brk_shm));
    g_brk = NULL;
  }
}

/* --- hooks ------------------------------------------------------------ */

static pid_t fork_hook(void) {
  struct hyos_state *s = &g_state;
  fork_fn original = __atomic_load_n(&s->orig_fork, __ATOMIC_ACQUIRE);
  if (!original) original = (fork_fn)dlsym(RTLD_NEXT, "fork");
  pid_t result = original ? original() : -1;

  if (result == 0) on_fork_child_state();

  return result;
}

static int setname_hook(pthread_t thread, const char *name) {
  struct hyos_state *s = &g_state;
  setname_fn original = __atomic_load_n(&s->orig_setname, __ATOMIC_ACQUIRE);
  int result = original ? original(thread, name) : -1;

  if ((result == 0 || result == ERANGE) && s->in_child && !s->fired &&
      gettid() == getpid() && pthread_equal(thread, pthread_self()) != 0 &&
      name && name[0]) {
    snprintf(s->captured_name, sizeof(s->captured_name), "%s", name);
    s->name_ready = 1;
  }

  return result;
}

/* --- delivery --------------------------------------------------------- */

static void fill_process_name(char *out, size_t out_size, const char *pkg_name) {
  struct hyos_state *s = &g_state;

  if (s->name_ready && s->captured_name[0]) {
    const char *cap = s->captured_name;
    size_t cap_len = strlen(cap);

    /* INFO: The spawner names the thread with the kernel comm limit (15 chars),
               keeping the TAIL of the name ("m.miui.weather2" for
               "com.miui.weather2"). When that looks truncated, rebuild the real
               process name from the package name given to setcontext. */
    if (cap_len >= 15 && pkg_name && pkg_name[0]) {
      size_t pkg_len = strlen(pkg_name);
      const char *colon = strchr(cap, ':');

      if (colon) {
        /* "<tail of pkg>:suffix" -> "<pkg>:suffix" when the tail fits the pkg. */
        size_t head = (size_t)(colon - cap);
        if (head <= pkg_len && strncmp(pkg_name + pkg_len - head, cap, head) == 0) {
          snprintf(out, out_size, "%s%s", pkg_name, colon);

          return;
        }
      } else if (cap_len <= pkg_len && strcmp(pkg_name + pkg_len - cap_len, cap) == 0) {
        snprintf(out, out_size, "%s", pkg_name);

        return;
      }
    }

    snprintf(out, out_size, "%s", cap);

    return;
  }

  if (pkg_name && pkg_name[0] && strcmp(pkg_name, "com.android.shell") != 0) {
    snprintf(out, out_size, "%s", pkg_name);

    return;
  }

  char comm[64] = { 0 };
  FILE *file = fopen("/proc/self/comm", "re");
  if (file) {
    if (fgets(comm, sizeof(comm), file)) {
      size_t len = strlen(comm);
      while (len && comm[len - 1] == '\n') comm[--len] = '\0';
    }
    fclose(file);
  }

  snprintf(out, out_size, "%s", comm[0] ? comm : "hyos_app");
}

static void deliver_app_specialized(const char *pkg_name, const char *se_info) {
  struct hyos_state *s = &g_state;

  if (!s->in_child || s->fired) return;

  s->fired = 1;

  if (!s->module_count) {
    zn_hyos_broker_release();
    return;
  }

  char process_name[256] = { 0 };
  char package_name[256] = { 0 };
  char se_info_buf[512] = { 0 };

  fill_process_name(process_name, sizeof(process_name), pkg_name);
  snprintf(package_name, sizeof(package_name), "%s", pkg_name ? pkg_name : "");

  if (se_info && se_info[0]) {
    snprintf(se_info_buf, sizeof(se_info_buf), "%s", se_info);
  } else {
    int fd = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
      ssize_t n = read(fd, se_info_buf, sizeof(se_info_buf) - 1);
      close(fd);
      if (n > 0) {
        se_info_buf[n] = '\0';
        size_t slen = strlen(se_info_buf);
        while (slen && (se_info_buf[slen - 1] == '\n' || se_info_buf[slen - 1] == '\r')) {
          se_info_buf[--slen] = '\0';
        }
      }
    }
  }

  struct ZnHyosAppSpecializeArgs args = { process_name, package_name, se_info_buf };

  LOGI("hyos: app specialized process=%s package=%s se_info=%s",
       process_name, package_name, se_info_buf);

  for (int i = 0; i < s->module_count; i++) {
    if (s->modules[i].onAppSpecialized) s->modules[i].onAppSpecialized(&args);
  }

  /* Always unmap the shared broker table in app children once specialization completes. */
  zn_hyos_broker_release();
}

static int setcontext_hook(uid_t uid, int is_system_server, const char *se_info, const char *pkg_name) {
  struct hyos_state *s = &g_state;
  setcontext_fn original = __atomic_load_n(&s->orig_setcontext, __ATOMIC_ACQUIRE);
  int ret = original ? original(uid, is_system_server, se_info, pkg_name) : -1;

  if (ret == 0) {
    if (!is_system_server) {
      deliver_app_specialized(pkg_name, se_info);
    } else if (s->in_child) {
      s->in_child = 0;
      s->fired = 1;
      zn_hyos_broker_release();
    }
  } else if (s->in_child) {
    s->in_child = 0;
    zn_hyos_broker_release();
  }

  return ret;
}

/* --- installation ----------------------------------------------------- */

static void install_hooks(void) {
  struct hyos_state *s = &g_state;

  if (s->hooks_installed) return;
  s->hooks_installed = 1;

  /* Test flag: skip HyOS hooks to isolate boot hangs. */
  int skip = open(ZN_MODULE_DIR "/skip_hyos", O_RDONLY | O_CLOEXEC);
  if (skip >= 0) {
    close(skip);
    LOGW("hyos: hooks skipped by flag");
    return;
  }

  s->spawner_pid = getpid();
  pthread_atfork(atfork_prepare, atfork_parent, atfork_child);

  find_spawner_image();

  if (s->spawner_base && plti_init(&s->plti) &&
      plti_add_manual_lib(&s->plti, HYOS_SPAWNER, s->spawner_base)) {
    if (plti_add_hook(&s->plti, HYOS_SPAWNER, "fork", (void *)fork_hook,
                      (void **)&s->orig_fork) && s->orig_fork) {
      LOGI("hyos: PLT hooked fork");
    }

    if (plti_add_hook(&s->plti, HYOS_SPAWNER, "selinux_android_setcontext",
                      (void *)setcontext_hook, (void **)&s->orig_setcontext) &&
        s->orig_setcontext) {
      LOGI("hyos: PLT hooked selinux_android_setcontext");
    }
  }

  if (!s->orig_setcontext) {
    void *fn = dlsym(RTLD_DEFAULT, "selinux_android_setcontext");
    if (!fn) {
      void *handle = dlopen("libselinux.so", RTLD_NOW);
      if (handle) fn = dlsym(handle, "selinux_android_setcontext");
    }

    if (fn && ih_hook(fn, (void *)setcontext_hook, (void **)&s->orig_setcontext)) {
      LOGI("hyos: inline hooked selinux_android_setcontext");
    } else {
      LOGW("hyos: cannot hook selinux_android_setcontext");
    }
  }

  void *setname = dlsym(RTLD_DEFAULT, "pthread_setname_np");
  if (setname && ih_hook(setname, (void *)setname_hook, (void **)&s->orig_setname)) {
    LOGI("hyos: inline hooked pthread_setname_np");
  } else {
    LOGW("hyos: cannot hook pthread_setname_np");
  }

  if (s->orig_setcontext && !g_brk) {
    broker_start();
  }
}

void zn_hyos_init(const char *program) {
  struct hyos_state *s = &g_state;
  const char *slash = program ? strrchr(program, '/') : NULL;
  const char *base = slash ? slash + 1 : program;

  s->active = (base && strcmp(base, "hyos_spawner") == 0) ? 1 : 0;

  if (s->active) {
    LOGI("hyos: active in %s", program);
  }
}

const struct ZygiskNextRuntime *zn_hyos_runtime(void) {
  return g_state.active ? runtime_ptr() : NULL;
}

bool zn_hyos_in_child(void) {
  return g_state.in_child != 0;
}

static int hyos_register_module(const void *module) {
  struct hyos_state *s = &g_state;
  const struct ZygiskNextHyosModule *m = (const struct ZygiskNextHyosModule *)module;

  if (!m || !m->onAppSpecialized) return ZN_FAILED;
  if (m->target_api_version < 1 || m->target_api_version > ZYGISK_NEXT_HYOS_API_VERSION) {
    LOGE("hyos: module targets API %d, supported up to %d",
         m->target_api_version, ZYGISK_NEXT_HYOS_API_VERSION);

    return ZN_FAILED;
  }
  if (!s->active) return ZN_FAILED;
  if (s->module_count >= HYOS_MAX_MODULES) return ZN_FAILED;

  s->modules[s->module_count++] = *m;
  install_hooks();

  LOGI("hyos: module registered (%d)", s->module_count);

  return ZN_SUCCESS;
}

static const struct ZygiskNextRuntime kRuntime = {
  .type = ZN_RUNTIME_HYOS,
  .api_version = ZYGISK_NEXT_HYOS_API_VERSION,
  .registerModule = hyos_register_module,
};

static const struct ZygiskNextRuntime *runtime_ptr(void) {
  return &kRuntime;
}
