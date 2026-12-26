#include <dirent.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <elf.h>
#include <link.h>
#include <sys/ptrace.h>
#include <sys/user.h>

#include "zn_paths.h"
#include "logging.h"

#include "inject_zn.h"
#include "remote_csoloader.h"
#include "utils.h"
#include "zn_target.h"
#include "daemon.h"
#include "zn_loader_abi.h"

#ifndef MFD_CLOEXEC
  #define MFD_CLOEXEC 0x0001U
#endif

#ifndef ALIGN_UP
  #define ALIGN_UP(x, a) (((x) + ((a) - 1)) & ~((a) - 1))
#endif

struct zn_module_file {
  char module_dir[PATH_MAX];
  char lib_rel[ZN_LIB_REL_MAX];
  char id[ZN_ID_MAX];
  int companion;
};

struct collect_ctx {
  const char *program;
  struct zn_module_file *out;
  size_t max;
  size_t count;
};

static bool collect_cb(const char *id, const char *module_dir, const struct zn_rule *rule, void *vctx) {
  struct collect_ctx *c = vctx;
  if (c->count >= c->max) return false;
  if (!zn_target_matches(rule->by_name, rule->value, c->program)) return true;

  /* The library must be readable inside the module directory (no escaping links). */
  int fd = zn_open_beneath(module_dir, rule->lib_rel);
  if (fd < 0) {
    LOGW("zn-inject: module '%s' library missing or outside the module: %s", id, rule->lib_rel);

    return true;
  }
  close(fd);

  struct zn_module_file *m = &c->out[c->count];
  snprintf(m->module_dir, sizeof(m->module_dir), "%s", module_dir);
  snprintf(m->lib_rel, sizeof(m->lib_rel), "%s", rule->lib_rel);
  snprintf(m->id, sizeof(m->id), "%s", id);
  m->companion = rule->companion ? 1 : 0;

  LOGD("zn-inject: target %s -> %s/%s (companion=%d)", c->program, module_dir, rule->lib_rel, m->companion);

  c->count++;

  return c->count < c->max;
}

static size_t collect_modules(const char *program, struct zn_module_file *out, size_t max) {
  struct collect_ctx ctx = { .program = program, .out = out, .max = max, .count = 0 };
  if (max == 0) return 0;

  zn_scan_rules(zn_modules_dir(), collect_cb, &ctx);

  return ctx.count;
}

#define ZN_MAX_CACHED_TARGETS 128
#define ZN_CACHE_TTL_SEC      10

struct zn_cached_target {
  bool by_name;
  char value[PATH_MAX];
};

static struct zn_cached_target g_target_cache[ZN_MAX_CACHED_TARGETS];
static size_t g_target_cache_count = 0;
static bool g_target_cache_valid = false;
static time_t g_target_cache_mtime_sec = 0;
static long g_target_cache_mtime_nsec = 0;
static time_t g_target_cache_loaded_sec = 0;

static bool cache_cb(const char *id, const char *module_dir, const struct zn_rule *rule, void *ctx) {
  (void)id;
  (void)module_dir;
  (void)ctx;
  if (g_target_cache_count >= ZN_MAX_CACHED_TARGETS) return false;

  struct zn_cached_target *t = &g_target_cache[g_target_cache_count++];
  t->by_name = rule->by_name;
  snprintf(t->value, sizeof(t->value), "%s", rule->value);

  return g_target_cache_count < ZN_MAX_CACHED_TARGETS;
}

static void reload_target_cache(const char *modules_dir, const struct stat *dir_st, time_t now_sec) {
  g_target_cache_count = 0;
  g_target_cache_valid = true;
  g_target_cache_mtime_sec = dir_st->st_mtim.tv_sec;
  g_target_cache_mtime_nsec = dir_st->st_mtim.tv_nsec;
  g_target_cache_loaded_sec = now_sec;

  zn_scan_rules(modules_dir, cache_cb, NULL);
}

bool zn_has_target(const char *program) {
  const char *modules_dir = zn_modules_dir();

  char off_flag[PATH_MAX];
  snprintf(off_flag, sizeof(off_flag), "%s/" ZN_MODULE_ID "/znnext_disabled", modules_dir);
  if (access(off_flag, F_OK) == 0) return false;

  struct stat dir_st;
  if (stat(modules_dir, &dir_st) != 0) return false;

  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  bool stale = !g_target_cache_valid ||
               dir_st.st_mtim.tv_sec != g_target_cache_mtime_sec ||
               dir_st.st_mtim.tv_nsec != g_target_cache_mtime_nsec ||
               (ts.tv_sec - g_target_cache_loaded_sec) >= ZN_CACHE_TTL_SEC;
  if (stale) {
    reload_target_cache(modules_dir, &dir_st, ts.tv_sec);
  }

  for (size_t i = 0; i < g_target_cache_count; i++) {
    if (zn_target_matches(g_target_cache[i].by_name, g_target_cache[i].value, program)) {
      return true;
    }
  }
  return false;
}

/* INFO: Create a memfd inside the target and copy the whole file at `path` into
           it from root via /proc/<pid>/fd/<n>. Returns the target fd, or -1. */
static int pump_memfd(int pid, struct user_regs_struct *regs, uintptr_t syscall_gadget,
                      uintptr_t name_addr, const char *id, const char *module_dir, const char *lib_rel) {
  /* RULE-020: the library must resolve inside the module directory. */
  int local_fd = zn_open_beneath(module_dir, lib_rel);
  if (local_fd < 0) {
    PLOGE("zn-inject: open %s/%s", module_dir, lib_rel);

    return -1;
  }

  struct stat st;
  if (fstat(local_fd, &st) != 0 || st.st_size <= 0) {
    PLOGE("zn-inject: fstat %s/%s", module_dir, lib_rel);
    close(local_fd);

    return -1;
  }

  /* INFO: Write a generic memfd name into target stack scratch so /proc/<pid>/maps
             does not expose an identifiable module-id tag. */
  static const char name[] = "jit-cache";
  size_t name_len = sizeof(name);
  if (write_proc(pid, name_addr, name, name_len) != (ssize_t)name_len) {
    LOGE("zn-inject: failed writing memfd name");
    close(local_fd);

    return -1;
  }

  long args[6];
  args[0] = (long)name_addr;
  args[1] = (long)MFD_CLOEXEC;

  long remote_fd = remote_syscall(pid, regs, syscall_gadget, SYS_memfd_create, args, 2);
  if (remote_fd < 0) {
    LOGE("zn-inject: remote memfd_create failed: %ld", remote_fd);
    close(local_fd);

    return -1;
  }

  /* INFO: Open the target's memfd from root and stream the library into it.
             This is a fresh open file description, so it does not disturb the
             offset the target will see. */
  char proc_fd[64];
  snprintf(proc_fd, sizeof(proc_fd), "/proc/%d/fd/%ld", pid, remote_fd);

  int wfd = open(proc_fd, O_WRONLY | O_CLOEXEC);
  if (wfd < 0) {
    PLOGE("zn-inject: open %s", proc_fd);
    close(local_fd);

    args[0] = remote_fd;
    remote_syscall(pid, regs, syscall_gadget, SYS_close, args, 1);

    return -1;
  }

  char buf[65536];
  ssize_t n;
  bool ok = true;
  for (;;) {
    do {
      n = read(local_fd, buf, sizeof(buf));
    } while (n == -1 && errno == EINTR);
    if (n == 0) break;
    if (n < 0) {
      PLOGE("zn-inject: read module");
      ok = false;
      break;
    }

    ssize_t off = 0;
    while (off < n) {
      ssize_t w;
      do {
        w = write(wfd, buf + off, (size_t)(n - off));
      } while (w == -1 && errno == EINTR);
      if (w <= 0) {
        PLOGE("zn-inject: write memfd");
        ok = false;

        break;
      }

      off += w;
    }

    if (!ok) break;
  }

  close(wfd);
  close(local_fd);

  if (!ok) {
    args[0] = remote_fd;
    remote_syscall(pid, regs, syscall_gadget, SYS_close, args, 1);

    return -1;
  }

  LOGD("zn-inject: pumped %s/%s (%lld bytes) into target fd %ld", module_dir, lib_rel, (long long)st.st_size, remote_fd);

  return (int)remote_fd;
}

/* INFO: A single PTRACE_SETREGSET can fail spuriously on a busy target. Retry a few times
           and verify the PC actually moved off the trap before detaching with SIGCONT. */
static bool set_regs_retry(int pid, struct user_regs_struct *regs) {
  for (int attempt = 0; attempt < 3; attempt++) {
    struct user_regs_struct check;
    if (set_regs(pid, regs) && get_regs(pid, &check) && check.REG_IP == regs->REG_IP) return true;
  }

  return false;
}

/* INFO: Undo the AT_ENTRY trap so a half-injected target resumes normally
           instead of jumping to the poisoned break address. */
static bool zn_fail_restore(int pid, uintptr_t addr_of_entry_addr, uintptr_t entry_addr,
                            struct user_regs_struct *backup) {
  (void)write_proc(pid, addr_of_entry_addr, &entry_addr, sizeof(entry_addr));
  backup->REG_IP = (long)entry_addr;
  if (!set_regs_retry(pid, backup))
    LOGE("zn-inject: failed to restore entry registers for %d", pid);

  return false;
}

bool inject_zn_on_main(int pid, const char *loader_path, const char *program) {
  struct zn_module_file modules[ZN_MAX_MODULES];
  size_t module_count = collect_modules(program, modules, ZN_MAX_MODULES);
  if (module_count == 0) {
    LOGE("zn-inject: no modules for %s", program);

    return false;
  }

  LOGI("zn-inject: injecting %s into %d (%zu module(s))", loader_path, pid, module_count);

  char pid_str[16];
  snprintf(pid_str, sizeof(pid_str), "%d", pid);

  struct user_regs_struct regs = { 0 };
  struct maps_info *map = parse_maps(pid_str);
  if (!map) {
    LOGE("zn-inject: failed to parse remote maps");

    return false;
  }

  if (!get_regs(pid, &regs)) {
    free_maps(map);

    return false;
  }

  /* INFO: Walk the kernel argument block to the auxv and find AT_ENTRY, same as
             the zygote injector. */
  uintptr_t arg = (uintptr_t)regs.REG_SP;
  uintptr_t argc = 0;
  if (read_proc(pid, arg, &argc, sizeof(argc)) != (ssize_t)sizeof(argc) || argc > 65536) {
    LOGE("zn-inject: failed reading argc");
    free_maps(map);
    return false;
  }

  char **argv = (char **)((uintptr_t *)arg + 1);
  char **envp = argv + argc + 1;

  char **p = envp;
  bool envp_terminated = false;
  for (size_t i = 0; i < 65536; i++) {
    uintptr_t buf = 0;
    if (read_proc(pid, (uintptr_t)p, &buf, sizeof(buf)) != (ssize_t)sizeof(buf)) {
      LOGE("zn-inject: failed reading envp");
      free_maps(map);
      return false;
    }

    if (buf == 0) {
      envp_terminated = true;
      break;
    }

    p++;
  }
  if (!envp_terminated) {
    LOGE("zn-inject: envp terminator not found");
    free_maps(map);
    return false;
  }
  p++;

  ElfW(auxv_t) *v = (ElfW(auxv_t) *)p;
  uintptr_t entry_addr = 0;
  uintptr_t addr_of_entry_addr = 0;

  for (size_t i = 0; i < 1024; i++) {
    ElfW(auxv_t) ab = { 0 };
    if (read_proc(pid, (uintptr_t)v, &ab, sizeof(ab)) != (ssize_t)sizeof(ab)) {
      LOGE("zn-inject: failed reading auxv");
      free_maps(map);
      return false;
    }

    if (ab.a_type == AT_ENTRY) {
      entry_addr = (uintptr_t)ab.a_un.a_val;
      addr_of_entry_addr = (uintptr_t)v + offsetof(ElfW(auxv_t), a_un);

      break;
    }

    if (ab.a_type == AT_NULL) break;

    v++;
  }

  if (entry_addr == 0) {
    LOGE("zn-inject: failed to get AT_ENTRY");
    free_maps(map);

    return false;
  }

  uintptr_t break_addr = (uintptr_t)((intptr_t)(-0x0F & ~1) | (intptr_t)((uintptr_t)entry_addr & 1));
  if (write_proc(pid, addr_of_entry_addr, &break_addr, sizeof(break_addr)) != (ssize_t)sizeof(break_addr)) {
    free_maps(map);

    return false;
  }

  ptrace(PTRACE_CONT, pid, 0, 0);

  int status;
  wait_for_trace(pid, &status, __WALL);
  if (!(WIFSTOPPED(status) && WSTOPSIG(status) == SIGSEGV)) {
    LOGE("zn-inject: target did not fault at entry (status %x)", status);
    free_maps(map);

    /* INFO: Best effort: put the real AT_ENTRY back so a still-alive target is not left poisoned. */
    (void)write_proc(pid, addr_of_entry_addr, &entry_addr, sizeof(entry_addr));

    return false;
  }

  if (!get_regs(pid, &regs)) {
    free_maps(map);
    (void)write_proc(pid, addr_of_entry_addr, &entry_addr, sizeof(entry_addr));

    return false;
  }

  /* INFO: Capture a clean register snapshot now. The break is still armed in
             auxv and REG_IP points at the poisoned address; every failure from
             here on must restore the real entry via zn_fail_restore. */
  struct user_regs_struct backup;
  memcpy(&backup, &regs, sizeof(regs));

  if (((uintptr_t)regs.REG_IP & ~(uintptr_t)1) != ((uintptr_t)break_addr & ~(uintptr_t)1)) {
    LOGE("zn-inject: stopped at unexpected addr %p", (void *)regs.REG_IP);
    free_maps(map);

    return zn_fail_restore(pid, addr_of_entry_addr, entry_addr, &backup);
  }

  LOGD("zn-inject: stopped at entry, linker ready");

  /* INFO: Restore the real entry so the target runs normally afterwards. */
  if (write_proc(pid, addr_of_entry_addr, &entry_addr, sizeof(entry_addr)) != (ssize_t)sizeof(entry_addr)) {
    free_maps(map);

    return zn_fail_restore(pid, addr_of_entry_addr, entry_addr, &backup);
  }

  free_maps(map);
  map = parse_maps(pid_str);
  if (!map) {
    LOGE("zn-inject: failed to re-parse remote maps");

    return zn_fail_restore(pid, addr_of_entry_addr, entry_addr, &backup);
  }

  struct maps_info *local_map = parse_maps("self");
  if (!local_map) {
    LOGE("zn-inject: failed to parse local maps");
    free_maps(map);

    return zn_fail_restore(pid, addr_of_entry_addr, entry_addr, &backup);
  }

  void *libc_return_addr = find_module_return_addr(map, "libc.so");
  if (libc_return_addr == NULL) {
    LOGE("zn-inject: libc return address not found");
    free_maps(local_map);
    free_maps(map);

    return zn_fail_restore(pid, addr_of_entry_addr, entry_addr, &backup);
  }

  uintptr_t loader_base = 0, loader_entry = 0;
  size_t loader_size = 0;
  if (!remote_csoloader_load_and_resolve_entry(pid, &regs, map, local_map, loader_path,
                                               &loader_base, &loader_size, &loader_entry)) {
    LOGE("zn-inject: CSOLoader mapping of loader failed");
    free_maps(local_map);
    free_maps(map);

    return zn_fail_restore(pid, addr_of_entry_addr, entry_addr, &backup);
  }

  free_maps(local_map);

  /* libc.so does not move during CSOLoader mapping; reuse `map` instead of re-parsing /proc/<pid>/maps. */
  uintptr_t syscall_gadget = find_syscall_gadget(pid, map);
  free_maps(map);
  if (!syscall_gadget) {
    LOGE("zn-inject: no syscall gadget");

    return zn_fail_restore(pid, addr_of_entry_addr, entry_addr, &backup);
  }

  /* INFO: Allocate one validated RW page in the target up front and reuse it for
             both the memfd-name scratch and the loader plan. Writing to a guessed
             offset below SP risked hitting an unmapped page or a live frame; this
             mapping is known-good and is unmapped on every exit path below. */
  struct zn_plan plan;
  memset(&plan, 0, sizeof(plan));
  plan.magic = ZN_PLAN_MAGIC;
  plan.version = ZN_PLAN_VERSION;

  long ps = sysconf(_SC_PAGESIZE);
  size_t page_size = ps > 0 ? (size_t)ps : 0x1000;
  size_t plan_map_size = ALIGN_UP(sizeof(plan), page_size);
  long margs[6];
  margs[0] = 0;
  margs[1] = (long)plan_map_size;
  margs[2] = PROT_READ | PROT_WRITE;
  margs[3] = MAP_PRIVATE | MAP_ANONYMOUS;
  margs[4] = -1;
  margs[5] = 0;

  uintptr_t plan_addr = (uintptr_t)remote_syscall(pid, &regs, syscall_gadget, SYS_mmap, margs, 6);
  if (plan_addr == 0 || plan_addr >= (uintptr_t)-4095) {
    LOGE("zn-inject: remote mmap for plan scratch failed");
    long largs[2] = { (long)loader_base, (long)loader_size };
    remote_syscall(pid, &regs, syscall_gadget, SYS_munmap, largs, 2);

    return zn_fail_restore(pid, addr_of_entry_addr, entry_addr, &backup);
  }

  uintptr_t scratch_addr = plan_addr;

  uint32_t slot = 0;
  for (size_t i = 0; i < module_count && slot < ZN_MAX_MODULES; i++) {
    int rfd = pump_memfd(pid, &regs, syscall_gadget, scratch_addr, modules[i].id, modules[i].module_dir, modules[i].lib_rel);
    if (rfd < 0) {
      LOGW("zn-inject: skipping module '%s' (pump failed)", modules[i].id);

      continue;
    }

    plan.modules[slot].lib_fd = rfd;
    plan.modules[slot].companion = modules[i].companion;
    snprintf(plan.modules[slot].id, sizeof(plan.modules[slot].id), "%s", modules[i].id);
    snprintf(plan.modules[slot].lib_rel, sizeof(plan.modules[slot].lib_rel), "%s", modules[i].lib_rel);

    if (modules[i].companion &&
        rezygiskd_register_zn_channel(pid, modules[i].id) != 0)
      LOGW("zn-inject: failed to register channel for '%s'", modules[i].id);

    slot++;
  }

  plan.module_count = slot;

  /* INFO: Clear the memfd-name bytes; the full plan overwrites them below. */
  char zeros[16] = { 0 };
  (void)write_proc(pid, scratch_addr, zeros, sizeof(zeros));

  if (slot == 0) {
    LOGE("zn-inject: no modules pumped");
    long uargs[2] = { (long)plan_addr, (long)plan_map_size };
    remote_syscall(pid, &regs, syscall_gadget, SYS_munmap, uargs, 2);
    long largs[2] = { (long)loader_base, (long)loader_size };
    remote_syscall(pid, &regs, syscall_gadget, SYS_munmap, largs, 2);

    return zn_fail_restore(pid, addr_of_entry_addr, entry_addr, &backup);
  }

  if (write_proc(pid, plan_addr, &plan, sizeof(plan)) != (ssize_t)sizeof(plan)) {
    LOGE("zn-inject: failed writing plan to target");
    for (uint32_t j = 0; j < slot; j++) {
      long cfd[1] = { plan.modules[j].lib_fd };
      remote_syscall(pid, &regs, syscall_gadget, SYS_close, cfd, 1);
    }
    long uargs[2] = { (long)plan_addr, (long)plan_map_size };
    remote_syscall(pid, &regs, syscall_gadget, SYS_munmap, uargs, 2);
    long largs[2] = { (long)loader_base, (long)loader_size };
    remote_syscall(pid, &regs, syscall_gadget, SYS_munmap, largs, 2);

    return zn_fail_restore(pid, addr_of_entry_addr, entry_addr, &backup);
  }

  long cargs[3];
  cargs[0] = (long)plan_addr;
  cargs[1] = (long)sizeof(plan);
  cargs[2] = 0;

  remote_call_guarded(pid, &regs, loader_entry, (uintptr_t)libc_return_addr, cargs, 3,
                      plan_addr + offsetof(struct zn_plan, guard_active));

  bool ok = ((uintptr_t)regs.REG_IP == (uintptr_t)libc_return_addr);

  /* On fault, read back the plan before unmapping so we only close FDs the loader didn't already close. */
  if (!ok) {
    (void)read_proc(pid, plan_addr, &plan, sizeof(plan));
  }

  /* Unmap the temporary plan page regardless of loader outcome. */
  long uargs[2] = { (long)plan_addr, (long)plan_map_size };
  remote_syscall(pid, &regs, syscall_gadget, SYS_munmap, uargs, 2);

  if (!ok) {
    LOGE("zn-inject: loader entry faulted at %p", (void *)regs.REG_IP);
    for (uint32_t j = 0; j < slot; j++) {
      if (plan.modules[j].lib_fd >= 0) {
        long cfd[1] = { plan.modules[j].lib_fd };
        remote_syscall(pid, &regs, syscall_gadget, SYS_close, cfd, 1);
      }
    }

    return zn_fail_restore(pid, addr_of_entry_addr, entry_addr, &backup);
  }

  backup.REG_IP = (long)entry_addr;
  if (!set_regs_retry(pid, &backup))
    return zn_fail_restore(pid, addr_of_entry_addr, entry_addr, &backup);

  LOGI("zn-inject: done, %u module(s) handed to loader", slot);

  return true;
}
