/* INFO: ReZygisk native Zygisk Next (ZN) loader.
 *
 *   Mapped into a ZN target process by the root-side injector (see
 *   src/ptracer/inject_zn.c) using the same remote CSOLoader + remote_call
 *   mechanism ReZygisk already uses for zygote. CSOLoader resolves the exported
 *   `entry` symbol and the injector calls it with a pointer to a struct zn_plan
 *   that lives in the target's address space.
 *
 *   This file implements the public Zygisk Next API (zygisk_next_api.h,
 *   API version 4) against ReZygisk's own primitives:
 *     - module loading via android_dlopen_ext(ANDROID_DLEXT_USE_LIBRARY_FD)
 *     - pltHook via plti
 *     - the symbol resolver via ElfImg (elf_util)
 *
 *   The API is fully implemented, including companion processes for modules
 *   that declare `companion` in their zn_modules.txt entry.
 */

#include <android/dlext.h>
#include <dlfcn.h>
#include <stdatomic.h>
#include <link.h>
#include <pthread.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <sys/un.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <string.h>
#include <signal.h>
#include <sys/syscall.h>
#include <unistd.h>

#define LOG_TAG "zygisk-zn64"

#include "logging.h"

#include "elf_util.h"
#include "hyos_runtime.h"
#include "inline_hook.h"
#include "plti.h"
#include "daemon.h"
#include "zn_guard.h"
#include "zn_loader_abi.h"
#include "zygisk_next_api.h"

/* INFO: One plti context shared by every module loaded into this process. */
static struct plti g_plti;
static bool g_plti_ready = false;

static bool ensure_plti(void) {
  if (g_plti_ready) return true;

  if (!plti_init(&g_plti)) {
    LOGE("zn-loader: plti_init failed");

    return false;
  }

  g_plti_ready = true;

  return true;
}

/* INFO: Resolve the on-disk path of the mapped library that owns `base_addr` by
           scanning /proc/self/maps for the file-backed mapping whose range
           contains it. */
static bool find_lib_path_for_addr_uncached(uintptr_t addr, char *out, size_t out_size) {
  FILE *maps = fopen("/proc/self/maps", "re");
  if (!maps) return false;

  char line[512];
  bool found = false;

  while (fgets(line, sizeof(line), maps)) {
    uintptr_t start = 0, end = 0;
    char path[256];
    path[0] = '\0';

    /* INFO: "start-end perms off dev inode path" */
    if (sscanf(line, "%" SCNxPTR "-%" SCNxPTR " %*s %*s %*s %*s %255[^\n]", &start, &end, path) < 2)
      continue;

    if (addr < start || addr >= end) continue;
    if (path[0] != '/') continue;

    /* INFO: Trim leading spaces left by the %[^\n] capture. */
    char *p = path;
    while (*p == ' ') p++;

    snprintf(out, out_size, "%s", p);
    found = true;

    break;
  }

  fclose(maps);

  return found;
}

/* INFO: Resolve a bare soname (e.g. "libc.so") to the full path and load base
           of its first file-backed mapping in /proc/self/maps. */
static bool find_lib_by_name_uncached(const char *name, char *out_path, size_t out_size, uintptr_t *out_base) {
  FILE *maps = fopen("/proc/self/maps", "re");
  if (!maps) return false;

  char line[512];
  bool found = false;

  while (fgets(line, sizeof(line), maps)) {
    uintptr_t start = 0, end = 0;
    char path[256];
    path[0] = '\0';

    if (sscanf(line, "%" SCNxPTR "-%" SCNxPTR " %*s %*s %*s %*s %255[^\n]", &start, &end, path) < 3)
      continue;

    char *p = path;
    while (*p == ' ') p++;
    if (p[0] != '/') continue;

    const char *slash = strrchr(p, '/');
    const char *base = slash ? slash + 1 : p;
    if (strcmp(base, name) != 0) continue;

    snprintf(out_path, out_size, "%s", p);
    if (out_base) *out_base = start;
    found = true;

    break;
  }

  fclose(maps);

  return found;
}

/* INFO: One /proc/self/maps snapshot shared by every module thread. A module that hooks
           N symbols would otherwise re-open and re-scan maps N times at app startup. */
#define MAPS_CACHE_MAX 1024

struct maps_cache_entry {
  uintptr_t start;
  uintptr_t end;
  char path[256];
};

static pthread_mutex_t g_maps_cache_lock = PTHREAD_MUTEX_INITIALIZER;
static _Atomic pid_t g_maps_cache_lock_owner;
static struct maps_cache_entry g_maps_cache[MAPS_CACHE_MAX];
static size_t g_maps_cache_count;
static bool g_maps_cache_valid;

static void maps_cache_lock(void) {
  pthread_mutex_lock(&g_maps_cache_lock);
  atomic_store_explicit(&g_maps_cache_lock_owner, (pid_t)syscall(SYS_gettid), memory_order_release);
}

static void maps_cache_unlock(void) {
  atomic_store_explicit(&g_maps_cache_lock_owner, 0, memory_order_release);
  pthread_mutex_unlock(&g_maps_cache_lock);
}

static void maps_cache_refresh_locked(void) {
  FILE *maps = fopen("/proc/self/maps", "re");
  if (!maps) return;

  char line[512];
  size_t n = 0;
  while (fgets(line, sizeof(line), maps)) {
    uintptr_t start = 0, end = 0;
    char path[256];
    path[0] = '\0';
    if (sscanf(line, "%" SCNxPTR "-%" SCNxPTR " %*s %*s %*s %*s %255[^\n]", &start, &end, path) < 3)
      continue;
    char *p = path;
    while (*p == ' ') p++;
    if (p[0] != '/') continue;

    /* Merge consecutive VMAs belonging to the same mapped library so each .so takes 1 slot. */
    if (n > 0 && strcmp(g_maps_cache[n - 1].path, p) == 0) {
      if (start < g_maps_cache[n - 1].start) g_maps_cache[n - 1].start = start;
      if (end > g_maps_cache[n - 1].end) g_maps_cache[n - 1].end = end;
      continue;
    }
    if (n >= MAPS_CACHE_MAX) continue;

    struct maps_cache_entry *e = &g_maps_cache[n++];
    e->start = start;
    e->end = end;
    snprintf(e->path, sizeof(e->path), "%s", p);
  }
  fclose(maps);
  g_maps_cache_count = n;
  g_maps_cache_valid = true;
}

static bool find_lib_path_for_addr(uintptr_t addr, char *out, size_t out_size) {
  maps_cache_lock();
  bool refreshed = false;
  if (!g_maps_cache_valid) {
    maps_cache_refresh_locked();
    refreshed = true;
  }
  for (size_t i = 0; i < g_maps_cache_count; i++) {
    const struct maps_cache_entry *e = &g_maps_cache[i];
    if (addr >= e->start && addr < e->end) {
      snprintf(out, out_size, "%s", e->path);
      maps_cache_unlock();
      return true;
    }
  }
  if (!refreshed) maps_cache_refresh_locked();
  for (size_t i = 0; i < g_maps_cache_count; i++) {
    const struct maps_cache_entry *e = &g_maps_cache[i];
    if (addr >= e->start && addr < e->end) {
      snprintf(out, out_size, "%s", e->path);
      maps_cache_unlock();
      return true;
    }
  }
  maps_cache_unlock();

  return find_lib_path_for_addr_uncached(addr, out, out_size);
}

static bool find_lib_by_name(const char *name, char *out_path, size_t out_size, uintptr_t *out_base) {
  maps_cache_lock();
  bool refreshed = false;
  if (!g_maps_cache_valid) {
    maps_cache_refresh_locked();
    refreshed = true;
  }
  for (size_t pass = 0; pass < 2; pass++) {
    for (size_t i = 0; i < g_maps_cache_count; i++) {
      const struct maps_cache_entry *e = &g_maps_cache[i];
      const char *slash = strrchr(e->path, '/');
      const char *base = slash ? slash + 1 : e->path;
      if (strcmp(base, name) != 0) continue;
      snprintf(out_path, out_size, "%s", e->path);
      if (out_base) *out_base = e->start;
      maps_cache_unlock();
      return true;
    }
    if (pass == 0 && !refreshed) maps_cache_refresh_locked();
  }
  maps_cache_unlock();

  return find_lib_by_name_uncached(name, out_path, out_size, out_base);
}

/* --- ZygiskNextAPI implementations ------------------------------------ */

/* INFO: Every successful pltHook is remembered so that it can be undone with
           the documented "pltHook(base, symbol, original, ...)" convention. */
#define PLT_REC_MAX 128

struct plt_rec {
  char lib[256];
  char symbol[128];
  void *original;
  bool used;
};

static struct plt_rec g_plt_recs[PLT_REC_MAX];
static pthread_mutex_t g_plt_lock = PTHREAD_MUTEX_INITIALIZER;
static _Atomic pid_t g_plt_lock_owner;

static void plt_lock(void) {
  pthread_mutex_lock(&g_plt_lock);
  atomic_store_explicit(&g_plt_lock_owner, (pid_t)syscall(SYS_gettid), memory_order_release);
}

static void plt_unlock(void) {
  atomic_store_explicit(&g_plt_lock_owner, 0, memory_order_release);
  pthread_mutex_unlock(&g_plt_lock);
}

static void comp_unlock(void);
static _Atomic pid_t g_comp_lock_owner;

/* INFO: A module fault inside an API call (bad pointer) longjmps out while this thread still
           owns one of the API locks; release all of them so later modules can still run. */
static void release_stale_locks(void) {
  pid_t tid = (pid_t)syscall(SYS_gettid);
  if (atomic_load_explicit(&g_plt_lock_owner, memory_order_acquire) == tid) plt_unlock();
  if (tid && atomic_load_explicit(&g_maps_cache_lock_owner, memory_order_acquire) == tid) maps_cache_unlock();
  ih_release_stale_locks();
  if (tid && atomic_load_explicit(&g_comp_lock_owner, memory_order_acquire) == tid) comp_unlock();
}

static struct plt_rec *plt_rec_find_original(const char *lib, const char *symbol, void *original) {
  for (size_t i = 0; i < PLT_REC_MAX; i++) {
    struct plt_rec *r = &g_plt_recs[i];
    if (!r->used || r->original != original) continue;
    if (strcmp(r->lib, lib) != 0 || strcmp(r->symbol, symbol) != 0) continue;

    return r;
  }

  return NULL;
}

static int api_plt_hook(void *base_addr, const char *symbol, void *hook_handler, void **original) {
  if (!base_addr || !symbol || !hook_handler) return ZN_FAILED;

  char lib_path[256];
  if (!find_lib_path_for_addr((uintptr_t)base_addr, lib_path, sizeof(lib_path))) {
    LOGE("zn-loader: pltHook: no library maps base %p", base_addr);

    return ZN_FAILED;
  }

  if (strlen(symbol) >= sizeof(((struct plt_rec *)0)->symbol)) return ZN_FAILED;

  plt_lock();
  if (!ensure_plti()) {
    plt_unlock();
    return ZN_FAILED;
  }

  if (!plti_add_manual_lib(&g_plti, lib_path, (uintptr_t)base_addr)) {
    LOGE("zn-loader: pltHook: plti_add_manual_lib(%s) failed", lib_path);
    plt_unlock();

    return ZN_FAILED;
  }

  /* INFO: hook_handler is the value a previous pltHook returned in `original`
             for this very symbol: that is the unhook request. */
  struct plt_rec *prev = plt_rec_find_original(lib_path, symbol, hook_handler);
  if (prev) {
    void *orig = prev->original;
    bool ok = plti_remove_hook(&g_plti, lib_path, symbol, &orig);
    if (ok) memset(prev, 0, sizeof(*prev));
    plt_unlock();

    if (!ok) LOGE("zn-loader: pltHook: unhook %s!%s failed", lib_path, symbol);
    else LOGD("zn-loader: pltHook unhooked %s!%s", lib_path, symbol);

    return ok ? ZN_SUCCESS : ZN_FAILED;
  }

  void *orig = NULL;
  if (!plti_add_hook(&g_plti, lib_path, symbol, hook_handler, &orig)) {
    LOGE("zn-loader: pltHook: plti_add_hook(%s!%s) failed", lib_path, symbol);
    plt_unlock();

    return ZN_FAILED;
  }

  if (orig) {
    bool recorded = false;
    for (size_t i = 0; i < PLT_REC_MAX; i++) {
      if (g_plt_recs[i].used) continue;

      snprintf(g_plt_recs[i].lib, sizeof(g_plt_recs[i].lib), "%s", lib_path);
      snprintf(g_plt_recs[i].symbol, sizeof(g_plt_recs[i].symbol), "%s", symbol);
      g_plt_recs[i].original = orig;
      g_plt_recs[i].used = true;
      recorded = true;

      break;
    }

    if (!recorded) LOGW("zn-loader: pltHook record table full; %s!%s cannot be unhooked later", lib_path, symbol);
  }

  plt_unlock();

  if (original) *original = orig;

  LOGD("zn-loader: pltHook %s!%s -> %p", lib_path, symbol, hook_handler);

  return ZN_SUCCESS;
}

static int api_inline_hook(void *target, void *addr, void **original) {
  if (!target || !addr) return ZN_FAILED;

  return ih_hook(target, addr, original) ? ZN_SUCCESS : ZN_FAILED;
}

static int api_inline_unhook(void *target) {
  if (!target) return ZN_FAILED;

  return ih_unhook(target) ? ZN_SUCCESS : ZN_FAILED;
}

struct ZnSymbolResolver {
  ElfImg *img;
};

static struct ZnSymbolResolver *api_new_symbol_resolver(const char *path, void *base_addr) {
  if (!path) return NULL;

  /* INFO: Accept a bare soname like "libc.so": resolve it against this
             process' maps to a full path and load base. */
  char resolved[256];
  const char *elf_path = path;
  void *base = base_addr;

  if (!strchr(path, '/') || !base) {
    char full[256];
    uintptr_t found_base = 0;
    if (find_lib_by_name(strrchr(path, '/') ? strrchr(path, '/') + 1 : path,
                         full, sizeof(full), &found_base)) {
      snprintf(resolved, sizeof(resolved), "%s", full);
      elf_path = resolved;
      if (!base) base = (void *)found_base;
    }
  }

  ElfImg *img = ElfImg_create(elf_path, base);
  if (!img) {
    LOGE("zn-loader: newSymbolResolver(%s) failed", path);

    return NULL;
  }

  struct ZnSymbolResolver *r = calloc(1, sizeof(*r));
  if (!r) {
    ElfImg_destroy(img);

    return NULL;
  }

  r->img = img;

  return r;
}

static void api_free_symbol_resolver(struct ZnSymbolResolver *resolver) {
  if (!resolver) return;

  if (resolver->img) ElfImg_destroy(resolver->img);

  free(resolver);
}

static void *api_get_base_address(struct ZnSymbolResolver *resolver) {
  if (!resolver || !resolver->img) return NULL;

  return resolver->img->base;
}

static void *api_symbol_lookup(struct ZnSymbolResolver *resolver, const char *name, bool prefix, size_t *size) {
  if (!resolver || !resolver->img || !name) return NULL;

  /* INFO: Per zygisk_next_api.h, `size` receives the symbol's size when found. */
  size_t found_size = 0;
  ElfW(Addr) addr = prefix ? getSymbAddressByPrefixWithSize(resolver->img, name, &found_size)
                           : getSymbAddressWithSize(resolver->img, name, &found_size);

  if (addr == 0) return NULL;
  if (size) *size = found_size;

  return (void *)(uintptr_t)addr;
}

static void api_for_each_symbols(struct ZnSymbolResolver *resolver,
                                 bool (*callback)(const char *name, void *addr, size_t size, void *data),
                                 void *data) {
  if (!resolver || !resolver->img || !callback) return;

  ElfImg *img = resolver->img;

  /* INFO: Prefer .symtab: it carries the named, sized symbols ZN modules walk. */
  if (_load_symtabs(img)) {
    size_t count = img->symtabs_count_;
    for (size_t i = 0; i < count; i++) {
      const char *name = img->symtabs_[i].name;
      if (!name) continue;

      ElfW(Sym) *sym = img->symtabs_[i].sym;
      if (sym->st_shndx == SHN_UNDEF) continue;

      void *addr = (void *)((uintptr_t)img->base + sym->st_value - img->bias);
      if (!callback(name, addr, sym->st_size, data)) return;
    }

    return;
  }

  /* INFO: No .symtab (stripped target): fall back to .dynsym. */
  if (!img->dynsym || !img->dynsym_start || !img->strtab || !img->strtab_start || !img->dynsym->sh_entsize) return;

  char *strings = (char *)img->strtab_start;
  size_t strtab_size = (size_t)img->strtab->sh_size;
  size_t count = (size_t)(img->dynsym->sh_size / img->dynsym->sh_entsize);
  for (size_t i = 0; i < count; i++) {
    ElfW(Sym) *sym = &img->dynsym_start[i];
    if (sym->st_name == 0 || sym->st_name >= strtab_size || sym->st_shndx == SHN_UNDEF) continue;

    const char *name = strings + sym->st_name;
    if (!name[0]) continue;

    void *addr = (void *)((uintptr_t)img->base + sym->st_value - img->bias);
    if (!callback(name, addr, sym->st_size, data)) return;
  }
}

/* --- companion processes ---------------------------------------------- */

struct zn_loaded_module {
  void *handle;
  char id[ZN_ID_MAX];
  bool companion;
  bool crashed;
};

static struct zn_loaded_module g_loaded[ZN_MAX_MODULES];
static size_t g_loaded_count = 0;

static struct zn_loaded_module *find_loaded_module(void *handle) {
  for (size_t i = 0; i < g_loaded_count; i++)
    if (g_loaded[i].handle == handle) return &g_loaded[i];

  return NULL;
}

static pthread_mutex_t g_comp_lock = PTHREAD_MUTEX_INITIALIZER;

static void comp_lock(void) {
  pthread_mutex_lock(&g_comp_lock);
  atomic_store_explicit(&g_comp_lock_owner, (pid_t)syscall(SYS_gettid), memory_order_release);
}

static void comp_unlock(void) {
  atomic_store_explicit(&g_comp_lock_owner, 0, memory_order_release);
  pthread_mutex_unlock(&g_comp_lock);
}

static void register_loaded_module(void *handle, const struct zn_module_slot *slot, bool companion) {
  comp_lock();
  if (g_loaded_count < ZN_MAX_MODULES) {
    struct zn_loaded_module *entry = &g_loaded[g_loaded_count++];
    entry->handle = handle;
    snprintf(entry->id, sizeof(entry->id), "%s", slot->id);
    entry->companion = companion;
  }
  comp_unlock();
}

static int api_connect_companion(void *handle) {
  if (!handle) return -1;

  comp_lock();
  struct zn_loaded_module *entry = find_loaded_module(handle);
  if (!entry || !entry->companion || entry->crashed) {
    comp_unlock();
    return -1;
  }

  char id[ZN_ID_MAX];
  snprintf(id, sizeof(id), "%s", entry->id);
  comp_unlock();

  /* INFO: Ask the daemon directly (single non-retrying connect, no waiting): works
             in root processes. HyOS app children use the spawner broker regardless of
             UID (system apps cannot reach the daemon socket either). */
  if (zn_hyos_in_child()) {
    /* INFO: HyOS app child: the filesystem socket is unreachable (EACCES), go via broker.
               hyos_runtime.c unmaps the shared broker table once onAppSpecialized completes. */
    int dfd = zn_hyos_broker_connect(id);
    LOGI("zn-loader: direct companion '%s' -> fd=%d", id, dfd);

    return dfd;
  }

  return rezygiskd_connect_zn_companion(id);
}

static const struct ZygiskNextRuntime *api_get_runtime(void) {
  return zn_hyos_runtime();
}

static const struct ZygiskNextAPI g_api = {
  .pltHook = api_plt_hook,
  .inlineHook = api_inline_hook,
  .inlineUnhook = api_inline_unhook,
  .newSymbolResolver = api_new_symbol_resolver,
  .freeSymbolResolver = api_free_symbol_resolver,
  .getBaseAddress = api_get_base_address,
  .symbolLookup = api_symbol_lookup,
  .forEachSymbols = api_for_each_symbols,
  .connectCompanion = api_connect_companion,
  .getRuntime = api_get_runtime,
};

/* --- module loading --------------------------------------------------- */

static struct zn_plan *g_plan;

struct module_call {
  struct ZygiskNextModule *mod;
  void *handle;
};

static void call_on_module_loaded(void *arg) {
  struct module_call *call = (struct module_call *)arg;
  call->mod->onModuleLoaded(call->handle, &g_api);
}

static void load_one_module(struct zn_module_slot *slot) {
  if (slot->lib_fd < 0) return;

  android_dlextinfo ext = { 0 };
  ext.flags = ANDROID_DLEXT_USE_LIBRARY_FD;
  ext.library_fd = slot->lib_fd;

  /* INFO: A name is still required for bookkeeping/soname; use the module id. */
  char soname[ZN_ID_MAX + 8];
  snprintf(soname, sizeof(soname), "%s.so", slot->id);

  void *handle = android_dlopen_ext(soname, RTLD_NOW, &ext);
  if (!handle) {
    const char *err = dlerror();
    LOGE("zn-loader: dlopen module '%s' failed: %s", slot->id, err ? err : "unknown");
    rezygiskd_report_zn_status(slot->id, 0, err ? err : "dlopen failed");

    close(slot->lib_fd);
    slot->lib_fd = -1;

    return;
  }

  struct ZygiskNextModule *mod = (struct ZygiskNextModule *)dlsym(handle, "zn_module");
  if (!mod) {
    LOGE("zn-loader: module '%s' has no zn_module symbol", slot->id);
    rezygiskd_report_zn_status(slot->id, 0, "missing zn_module symbol");
    dlclose(handle);
    close(slot->lib_fd);
    slot->lib_fd = -1;

    return;
  }

  if (mod->target_api_version > ZYGISK_NEXT_API_VERSION) {
    char msg[64];
    snprintf(msg, sizeof(msg), "api %d > %d", mod->target_api_version, ZYGISK_NEXT_API_VERSION);
    LOGE("zn-loader: module '%s' wants API %d > supported %d", slot->id,
         mod->target_api_version, ZYGISK_NEXT_API_VERSION);
    rezygiskd_report_zn_status(slot->id, 0, msg);
    dlclose(handle);
    close(slot->lib_fd);
    slot->lib_fd = -1;

    return;
  }

  if (!mod->onModuleLoaded) {
    LOGW("zn-loader: module '%s' has no onModuleLoaded", slot->id);
    rezygiskd_report_zn_status(slot->id, 0, "missing onModuleLoaded");
    dlclose(handle);
    close(slot->lib_fd);
    slot->lib_fd = -1;

    return;
  }

  bool companion = false;
  bool comp_failed = false;
  if (slot->companion) {
    if (rezygiskd_start_zn_companion(slot->id, slot->lib_fd, slot->lib_rel) == 0) {
      companion = true;
    } else {
      comp_failed = true;
      LOGW("zn-loader: failed to start companion for '%s'", slot->id);
    }
  }

  close(slot->lib_fd);
  slot->lib_fd = -1;
  register_loaded_module(handle, slot, companion);

  char detail[64];
  snprintf(detail, sizeof(detail), comp_failed ? "api %d (companion failed)" : "api %d",
           mod->target_api_version);
  rezygiskd_report_zn_status(slot->id, comp_failed ? 0 : 1, detail);

  LOGI("zn-loader: loading module '%s' (api %d)", slot->id, mod->target_api_version);

  struct module_call call = { .mod = mod, .handle = handle };
  uintptr_t fault_addr = 0;
  if (g_plan) g_plan->guard_active = 1;
  int sig = zn_run_guarded(call_on_module_loaded, &call, &fault_addr);
  if (g_plan) g_plan->guard_active = 0;
  if (sig != 0) {
    release_stale_locks();

    comp_lock();
    struct zn_loaded_module *entry = find_loaded_module(handle);
    if (entry) entry->crashed = true;
    comp_unlock();

    char msg[64];
    snprintf(msg, sizeof(msg), "crashed in onModuleLoaded: signal %d at %p", sig, (void *)fault_addr);
    LOGE("zn-loader: module '%s' %s; skipped, other modules continue", slot->id, msg);
    rezygiskd_report_zn_status(slot->id, 0, msg);
  }
}

/* INFO: Entry point resolved by CSOLoader and invoked via remote_call.
           arg0 points at a struct zn_plan in this process' address space. */
__attribute__((visibility("default")))
void entry(void *plan_ptr, size_t plan_size, int flag) {
  (void)flag;

  LOGI("zn-loader: injected, version %s, plan %p (%zu)", ZKSU_VERSION, plan_ptr, plan_size);

  if (!plan_ptr || plan_size < sizeof(struct zn_plan)) {
    LOGE("zn-loader: bad plan pointer/size");

    return;
  }

  struct zn_plan *plan = (struct zn_plan *)plan_ptr;
  g_plan = plan;
  if (plan->magic != ZN_PLAN_MAGIC || plan->version != ZN_PLAN_VERSION) {
    LOGE("zn-loader: bad plan magic/version %08x/%u", plan->magic, plan->version);

    return;
  }

  /* INFO: Decide the runtime (HyOS) before modules run, so onModuleLoaded can
             call api->getRuntime(). */
  char exe[256];
  ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
  if (n > 0) {
    exe[n] = '\0';
    zn_hyos_init(exe);
  }

  uint32_t count = plan->module_count;
  if (count > ZN_MAX_MODULES) count = ZN_MAX_MODULES;

  LOGD("zn-loader: %u module(s)", count);

  for (uint32_t i = 0; i < count; i++) load_one_module(&plan->modules[i]);

  g_plan = NULL;

  LOGI("zn-loader: done");
}
