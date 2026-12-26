#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <stddef.h>
#include <string.h>
#include <errno.h>

#include <ctype.h>
#include <inttypes.h>
#include <linux/limits.h>

#include <fcntl.h>
#include <link.h>
#include <signal.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/sysmacros.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <sys/stat.h>

#include "elf_util.h"

#include "utils.h"

ssize_t write_proc(int pid, uintptr_t remote_addr, const void *buf, size_t len) {
  LOGV("write to remote addr %" PRIxPTR " size %zu", remote_addr, len);

  struct iovec local = {
    .iov_base = (void *)buf,
    .iov_len = len
  };

  struct iovec remote = {
    .iov_base = (void *)remote_addr,
    .iov_len = len
  };

  ssize_t l = process_vm_writev(pid, &local, 1, &remote, 1, 0);
  if (l == -1) PLOGE("process_vm_writev");
  else if ((size_t)l != len) LOGW("not fully written: %zu, excepted %zu", l, len);

  return l;
}

ssize_t read_proc(int pid, uintptr_t remote_addr, void *buf, size_t len) {
  struct iovec local = {
    .iov_base = (void *)buf,
    .iov_len = len
  };

  struct iovec remote = {
    .iov_base = (void *)remote_addr,
    .iov_len = len
  };

  ssize_t l = process_vm_readv(pid, &local, 1, &remote, 1, 0);
  if (l == -1) PLOGE("process_vm_readv");
  else if ((size_t)l != len) LOGW("not fully read: %zu, excepted %zu", l, len);

  return l;
}

bool get_regs(int pid, struct user_regs_struct *regs) {
  struct iovec iov = {
    .iov_base = regs,
    .iov_len = sizeof(struct user_regs_struct),
  };

  if (ptrace(PTRACE_GETREGSET, pid, NT_PRSTATUS, &iov) == -1) {
    PLOGE("GETREGSET");

    return false;
  }

  return true;
}

bool set_regs(int pid, struct user_regs_struct *regs) {
  struct iovec iov = {
    .iov_base = regs,
    .iov_len = sizeof(struct user_regs_struct),
  };

  if (ptrace(PTRACE_SETREGSET, pid, NT_PRSTATUS, &iov) == -1) {
    PLOGE("SETREGSET");

    return false;
  }

  return true;
}

void get_addr_mem_region(struct maps_info *info, uintptr_t addr, char *buf, size_t buf_size) {
  for (size_t i = 0; i < info->length; i++) {
    const struct map_entry  *m = &info->maps[i];
    if (m->start <= addr && m->end > addr) {
      const char *path = m->path ? m->path : "<anonymous>";
      snprintf(buf, buf_size, "%s %s%s%s",
               path,
               m->perms & PROT_READ ? "r" : "-",
               m->perms & PROT_WRITE ? "w" : "-",
               m->perms & PROT_EXEC ? "x" : "-");

      return;
    }
  }

  snprintf(buf, buf_size, "<unknown>");
}

/* INFO: strrchr but without modifying the string */
const char *position_after(const char *str, const char needle) {
  const char *positioned = strrchr(str, needle);
  return positioned ? positioned + 1 : str;
}

void *find_module_return_addr(struct maps_info *map, const char *suffix) {
  for (size_t i = 0; i < map->length; i++) {
    const struct map_entry  *m = &map->maps[i];
    const char *file_name;

    if (!m->path || (m->perms & PROT_EXEC)) continue;

    file_name = position_after(m->path, '/');
    if (strlen(file_name) < strlen(suffix) || strncmp(file_name, suffix, strlen(suffix)) != 0) continue;

    return (void *)m->start;
  }

  return NULL;
}

void *find_module_base(struct maps_info *map, const char *file) {
  for (size_t i = 0; i < map->length; i++) {
    const struct map_entry  *m = &map->maps[i];
    if (!m->path || m->offset != 0) continue;
    if (strcmp(m->path, file) != 0) continue;

    return (void *)m->start;
  }

  return NULL;
}

void *find_func_addr(struct maps_info *local_info, struct maps_info *remote_info, const char *module, const char *func) {
  uint8_t *local_base = (uint8_t *)find_module_base(local_info, module);
  if (local_base == NULL) {
    LOGD("failed to find local base for module %s", module);

    return NULL;
  }

  uint8_t *remote_base = (uint8_t *)find_module_base(remote_info, module);
  if (remote_base == NULL) {
    LOGD("failed to find remote base for module %s", module);

    return NULL;
  }

  LOGD("found local base %p remote base %p", local_base, remote_base);

  ElfImg *mod = ElfImg_create(module, local_base);
  if (mod == NULL) {
    LOGW("failed to create elf img %s", module);

    return NULL;
  }

  uint8_t *sym = (uint8_t *)getSymbAddress(mod, func);
  if (sym == NULL) {
    LOGD("failed to find symbol %s in %s", func, module);

    ElfImg_destroy(mod);

    return NULL;
  }

  LOGD("found symbol %s in %s: %p", func, module, sym);

  uintptr_t addr = (uintptr_t)(sym - local_base) + (uintptr_t)remote_base;
  LOGD("addr %p", (void *)addr);

  ElfImg_destroy(mod);

  return (void *)addr;
}

void align_stack(struct user_regs_struct *regs, long preserve) {
  /* INFO: ~0xf is a negative value, and REG_SP is unsigned,
             so we must cast REG_SP to signed type before subtracting
             then cast back to unsigned type.
  */
  regs->REG_SP = (uintptr_t)((intptr_t)(regs->REG_SP - preserve) & ~0xf);
}

static bool is_guardable_fault(int sig) {
  return sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGFPE || sig == SIGABRT || sig == SIGTRAP;
}

static uintptr_t remote_call_impl(int pid, struct user_regs_struct *regs, uintptr_t func_addr, uintptr_t return_addr, long *args, size_t args_size, uintptr_t guard_flag_addr) {
  align_stack(regs, 0);

  LOGV("calling remote function %" PRIxPTR " args %zu", func_addr, args_size);

  for (size_t i = 0; i < args_size; i++) {
    LOGV("arg %p", (void *)args[i]);
  }

  for (size_t i = 0; i < args_size && i < 8; i++) {
    regs->regs[i] = args[i];
  }

  if (args_size > 8) {
    long remain = (args_size - 8) * sizeof(long);
    align_stack(regs, remain);

    write_proc(pid, (uintptr_t)regs->REG_SP, &args[8], remain);
  }

  regs->regs[30] = return_addr;
  regs->REG_IP = func_addr;
#ifdef __aarch64__
  /* INFO: Clear PSTATE.BTYPE (bits 11:10) so entering a BTI-guarded page doesn't SIGILL. */
  regs->pstate &= ~(0x3ULL << 10);
#endif

  if (!set_regs(pid, regs)) {
    LOGE("failed to set regs");

    return 0;
  }

  ptrace(PTRACE_CONT, pid, 0, 0);

  int status;
  int forwarded = 0;
  while (1) {
    wait_for_trace(pid, &status, __WALL);
    if (!get_regs(pid, regs)) {
      LOGE("failed to get regs after call");

      return 0;
    }

    if (guard_flag_addr != 0 && forwarded < 8 && WIFSTOPPED(status) &&
        is_guardable_fault(WSTOPSIG(status)) && (uintptr_t)regs->REG_IP != return_addr) {
      uint32_t active = 0;
      if (read_proc(pid, guard_flag_addr, &active, sizeof(active)) == (ssize_t)sizeof(active) && active == 1) {
        LOGW("remote call: forwarding signal %d at %p to the guarded target", WSTOPSIG(status), (void *)regs->REG_IP);
        ptrace(PTRACE_CONT, pid, 0, WSTOPSIG(status));
        forwarded++;

        continue;
      }
    }

    break;
  }

  if (WIFSTOPPED(status) && WSTOPSIG(status) == SIGSEGV) {
    if ((uintptr_t)regs->REG_IP != return_addr) {
      LOGE("wrong return addr %p", (void *) regs->REG_IP);

      return 0;
    }

    return regs->REG_RET;
  } else {
    char status_str[64];
    parse_status(status, status_str, sizeof(status_str));

    LOGE("stopped by other reason %s at addr %p", status_str, (void *)regs->REG_IP);
  }

  return 0;
}

uintptr_t remote_call(int pid, struct user_regs_struct *regs, uintptr_t func_addr, uintptr_t return_addr, long *args, size_t args_size) {
  return remote_call_impl(pid, regs, func_addr, return_addr, args, args_size, 0);
}

uintptr_t remote_call_guarded(int pid, struct user_regs_struct *regs, uintptr_t func_addr, uintptr_t return_addr, long *args, size_t args_size, uintptr_t guard_flag_addr) {
  return remote_call_impl(pid, regs, func_addr, return_addr, args, args_size, guard_flag_addr);
}

int fork_dont_care() {
  pid_t pid = fork();

  if (pid < 0) PLOGE("fork 1");
  else if (pid == 0) {
    pid = fork();
    if (pid < 0) {
      PLOGE("fork 2");
      _exit(1);
    } else if (pid > 0) {
      _exit(0);
    }
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGCHLD);
    sigprocmask(SIG_UNBLOCK, &mask, NULL);
  } else {
    int status;
    while (waitpid(pid, &status, __WALL) == -1 && errno == EINTR) {}
  }

  return pid;
}

uintptr_t find_syscall_gadget(int pid, struct maps_info *remote_map) {
  /* INFO: Find an aarch64 `svc #0` instruction in executable memory (vdso first). */
  const uint32_t svc_insn = 0xD4000001;
  const size_t insn_size = sizeof(svc_insn);

  for (int pass = 0; pass < 2; pass++) {
    bool vdso_only = pass == 0;

    for (size_t i = 0; i < remote_map->length; i++) {
      const struct map_entry  *m = &remote_map->maps[i];
      bool is_vdso = m->path && strstr(m->path, "[vdso]") != NULL;
      size_t region_size = m->end - m->start;

      if (!(m->perms & PROT_EXEC) || is_vdso != vdso_only) continue;

      if (region_size > (vdso_only ? 0x10000 : 0x100000))
        region_size = vdso_only ? 0x10000 : 0x100000;

      uint8_t *buf = malloc(region_size);
      if (!buf) continue;

      if (read_proc(pid, m->start, buf, region_size) != (ssize_t)region_size) {
        free(buf);

        continue;
      }

      for (size_t j = 0; j + insn_size <= region_size; j += insn_size) {
        if (memcmp(buf + j, &svc_insn, insn_size) != 0) continue;

        uintptr_t addr = m->start + j;

        LOGD("found syscall gadget in %s at offset 0x%zx", vdso_only ? "vdso" : (m->path ? m->path : "<anon>"), j);

        free(buf);

        return addr;
      }

      free(buf);
    }
  }

  LOGE("Failed to find syscall gadget in remote process");

  return 0;
}


#ifdef __aarch64__
  #define AARCH64_PSTATE_BTYPE_MASK (3ull << 10)
#endif

#define PTRACE_WAIT_TIMEOUT_MS 5000

static uint64_t utils_monotonic_us(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}

/* INFO: Bounded waitpid for injector helpers: returns pid on success, -1 on error/timeout. */
static pid_t waitpid_timeout(int pid, int *status, int flags, int timeout_ms) {
  uint64_t deadline = utils_monotonic_us() + (uint64_t)timeout_ms * 1000ULL;
  int polls = 0;
  while (1) {
    pid_t r = waitpid(pid, status, flags | WNOHANG);
    if (r == pid) return r;
    if (r == -1) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (utils_monotonic_us() >= deadline) {
      errno = ETIMEDOUT;
      return -1;
    }
    long sleep_ns = polls < 4 ? 25000L : (polls < 12 ? 100000L : 500000L);
    polls++;
    struct timespec nap = { .tv_sec = 0, .tv_nsec = sleep_ns };
    nanosleep(&nap, NULL);
  }
}

bool wait_for_ptrace_syscall_stop(int pid, int *status) {
  int step_retries = 0;
  while (1) {
    pid_t waited = waitpid_timeout(pid, status, __WALL, PTRACE_WAIT_TIMEOUT_MS);
    if (waited == -1) {
      PLOGE("waitpid_timeout");

      return false;
    }

    if (waited != pid) continue;

    if (!WIFSTOPPED(*status)) {
      char status_str[64];
      parse_status(*status, status_str, sizeof(status_str));
      LOGE("Remote syscall stop is not ptrace-stop: %s", status_str);

      return false;
    }

    int stop_sig = WSTOPSIG(*status);
    int stop_event = (*status >> 16) & 0xff;
    bool is_syscall_stop = stop_event == 0 && (stop_sig == SIGTRAP || stop_sig == (SIGTRAP | 0x80));

    if ((stop_sig == SIGSTOP || stop_sig == SIGTRAP) && stop_event == PTRACE_EVENT_STOP) {
      if (step_retries++ >= 4) {
        char status_str[64];
        parse_status(*status, status_str, sizeof(status_str));
        LOGE("Remote syscall stuck in ptrace-stop: %s", status_str);

        return false;
      }

      LOGV("Remote syscall got pending ptrace-stop, retrying (retry %d)", step_retries);

      if (ptrace(PTRACE_SYSCALL, pid, 0, 0) == -1) {
        PLOGE("PTRACE_SYSCALL retry");

        return false;
      }

      continue;
    }

    if (is_syscall_stop) return true;

    char status_str[64];
    parse_status(*status, status_str, sizeof(status_str));
    LOGE("Remote syscall unexpected stop: %s", status_str);

    return false;
  }
}

long remote_syscall(int pid, struct user_regs_struct *regs, uintptr_t syscall_gadget, long sysnr, long *args, size_t args_size) {
  LOGV("Remote syscall %ld args %zu at gadget %p", sysnr, args_size, (void *)syscall_gadget);

  long ret = -1;

  /* Save tracee's current register state (all architectures) */
  struct user_regs_struct saved_regs;
  if (!get_regs(pid, &saved_regs)) {
    LOGE("Failed to get regs for save");

    return -1;
  }

  /* Use *regs as scratch for aarch64 syscall setup: x8 = sysnr, x0-x5 = args */
  regs->regs[8] = sysnr;
  for (size_t i = 0; i < 6; i++) {
    regs->regs[i] = 0;
  }
  for (size_t i = 0; i < args_size && i < 6; i++) {
    regs->regs[i] = args[i];
  }
  regs->REG_IP = syscall_gadget;
  /* INFO: BTYPE so stepping the aarch64 vDSO svc will be accepted by the CPU */
  regs->pstate &= ~AARCH64_PSTATE_BTYPE_MASK;

  if (!set_regs(pid, regs)) {
    LOGE("Failed to set regs for syscall");

    goto restore_regs;
  }

  /* INFO: We must perform this code twice. The first time is to step into the syscall entry,
             and the second time is to step out of the syscall exit. */
  for (int i = 0; i < 2; i++) {
    if (ptrace(PTRACE_SYSCALL, pid, 0, 0) == -1) {
      PLOGE("PTRACE_SYSCALL");

      ret = -1;
      goto restore_regs;
    }

    int status;
    if (!wait_for_ptrace_syscall_stop(pid, &status)) goto restore_regs;

    if (i == 0)
      LOGV("Remote syscall %ld got PTRACE_SYSCALL entry-stop, continuing to exit-stop", sysnr);
  }

  if (!get_regs(pid, regs)) {
    LOGE("Failed to get regs after PTRACE_SYSCALL");

    ret = -1;
    goto restore_regs;
  }

  ret = (long)regs->REG_RET;

  LOGV("Remote syscall %ld succeeded: %ld", sysnr, ret);

  restore_regs:
    *regs = saved_regs;
    if (!set_regs(pid, regs)) LOGE("Failed to restore regs after syscall");

    return ret;
}

bool tracee_skip_syscall(int pid) {
  struct user_regs_struct regs;
  if (!get_regs(pid, &regs)) {
    LOGE("Failed to get seccomp regs");

    return false;
  }

  regs.REG_SYSNR = -1;
  if (!set_regs(pid, &regs)) {
    LOGE("Failed to set seccomp regs");

    return false;
  }

  /* INFO: It might not work, don't check for error */
  int sysnr = -1;
  struct iovec iov = {
    .iov_base = &sysnr,
    .iov_len = sizeof(int),
  };
  ptrace(PTRACE_SETREGSET, pid, NT_ARM_SYSTEM_CALL, &iov);
  return true;
}

void wait_for_trace(int pid, int *status, int flags) {
  while (1) {
    pid_t result = waitpid_timeout(pid, status, flags, PTRACE_WAIT_TIMEOUT_MS);
    if (result == -1) {
      PLOGE("wait %d failed", pid);
      /* INFO: Allow the caller can detect the failure */
      *status = 255 << 8; /* INFO: WIFEXITED, WEXITSTATUS=255 */

      return;
    }

    /* INFO: Forward SIGCHLD to the tracee instead of dropping it. */
    if (WIFSTOPPED(*status) && WSTOPSIG(*status) == SIGCHLD) {
      LOGI("process %d stopped by SIGCHLD, forwarding", pid);

      ptrace(PTRACE_CONT, pid, 0, SIGCHLD);

      continue;
    } else if (*status >> 8 == (SIGTRAP | (PTRACE_EVENT_SECCOMP << 8))) {
      tracee_skip_syscall(pid);

      ptrace(PTRACE_CONT, pid, 0, 0);

      continue;
    } else if (!WIFSTOPPED(*status)) {
      char status_str[64];
      parse_status(*status, status_str, sizeof(status_str));

      LOGE("process %d not stopped for trace: %s", pid, status_str);

      /* INFO: Return the status to the caller instead of killing the tracer */
      return;
    }

    return;
  }
}

void parse_status(int status, char *buf, size_t len) {
  snprintf(buf, len, "0x%x ", status);

  if (WIFEXITED(status)) {
    snprintf(buf + strlen(buf), len - strlen(buf), "exited with %d", WEXITSTATUS(status));
  } else if (WIFSIGNALED(status)) {
    snprintf(buf + strlen(buf), len - strlen(buf), "signaled with %s(%d)", sigabbrev_np(WTERMSIG(status)), WTERMSIG(status));
  } else if (WIFSTOPPED(status)) {
    snprintf(buf + strlen(buf), len - strlen(buf), "stopped by ");

    int stop_sig = WSTOPSIG(status);
    snprintf(buf + strlen(buf), len - strlen(buf), "signal=%s(%d),", sigabbrev_np(stop_sig), stop_sig);
    snprintf(buf + strlen(buf), len - strlen(buf), "event=%s", parse_ptrace_event(status));
  } else {
    snprintf(buf + strlen(buf), len - strlen(buf), "unknown");
  }
}

int get_program(int pid, char *buf, size_t size) {
  char path[PATH_MAX];
  snprintf(path, sizeof(path), "/proc/%d/exe", pid);

  ssize_t sz = readlink(path, buf, size);
  if (sz == -1) {
    PLOGE("readlink /proc/%d/exe", pid);

    return -1;
  }

  if ((size_t)sz >= size) {
    LOGW("Program path truncated (%zd >= %zu)", sz, size);

    sz = size - 1;
  }

  buf[sz] = '\0';

  return 0;
}
