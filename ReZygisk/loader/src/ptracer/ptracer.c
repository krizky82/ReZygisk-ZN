#include <stdio.h>
#include <stdlib.h>
#include <inttypes.h>
#include <string.h>

#include <link.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#include <elf.h>
#include <unistd.h>

#define LOG_TAG "zygisk-injector" LP_SELECT("32", "64")

#include "zn_paths.h"
#include "misc.h"
#include "utils.h"

#include "remote_csoloader.h"
#include "inject_zn.h"

bool inject_on_main(int pid, const char *lib_path) {
  LOGI("injecting %s to zygote %d", lib_path, pid);

  /*
    parsing KernelArgumentBlock

    https://cs.android.com/android/platform/superproject/main/+/main:bionic/libc/private/KernelArgumentBlock.h;l=30;drc=6d1ee77ee32220e4202c3066f7e1f69572967ad8
  */

  struct user_regs_struct regs = { 0 };

  /* INFO: The character limit for a 32-bit integer is 10 */
  char pid_str[10 + 1];
  snprintf(pid_str, sizeof(pid_str), "%d", pid);

  struct maps_info *map = parse_maps(pid_str);
  if (map == NULL) {
    LOGE("failed to parse remote maps");

    return false;
  }

  if (!get_regs(pid, &regs)) {
    free_maps(map);
    return false;
  }

  uintptr_t arg = (uintptr_t)regs.REG_SP;

  char addr_mem_region[1024];
  get_addr_mem_region(map, arg, addr_mem_region, sizeof(addr_mem_region));

  LOGV("kernel argument %" PRIxPTR " %s", arg, addr_mem_region);

  uintptr_t argc = 0;
  if (read_proc(pid, arg, &argc, sizeof(argc)) != (ssize_t)sizeof(argc) || argc > 65536) {
    LOGE("failed reading argc");
    free_maps(map);
    return false;
  }
  char **argv = (char **)((uintptr_t *)arg + 1);
  LOGV("argv %p, argc %zu", (void *)argv, (size_t)argc);

  char **envp = argv + argc + 1;
  LOGV("envp %p", (void *)envp);

  char **p = envp;
  bool envp_terminated = false;
  for (size_t i = 0; i < 65536; i++) {
    uintptr_t buf = 0;
    if (read_proc(pid, (uintptr_t)p, &buf, sizeof(buf)) != (ssize_t)sizeof(buf)) {
      LOGE("failed reading envp");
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
    LOGE("envp terminator not found");
    free_maps(map);
    return false;
  }

  p++;

  ElfW(auxv_t) *auxv = (ElfW(auxv_t) *)p;

  get_addr_mem_region(map, (uintptr_t)auxv, addr_mem_region, sizeof(addr_mem_region));
  LOGV("auxv %p %s", auxv, addr_mem_region);

  ElfW(auxv_t) *v = auxv;
  uintptr_t entry_addr = 0;
  uintptr_t addr_of_entry_addr = 0;

  for (size_t i = 0; i < 1024; i++) {
    ElfW(auxv_t) buf = { 0 };

    if (read_proc(pid, (uintptr_t)v, &buf, sizeof(buf)) != (ssize_t)sizeof(buf)) {
      LOGE("failed reading auxv");
      free_maps(map);
      return false;
    }

    if (buf.a_type == AT_ENTRY) {
      entry_addr = (uintptr_t)buf.a_un.a_val;
      addr_of_entry_addr = (uintptr_t)v + offsetof(ElfW(auxv_t), a_un);

      get_addr_mem_region(map, entry_addr, addr_mem_region, sizeof(addr_mem_region));
      LOGV("entry address %" PRIxPTR " %s (entry=%" PRIxPTR ", entry_addr=%" PRIxPTR ")", entry_addr,
            addr_mem_region, (uintptr_t)v, addr_of_entry_addr);

      break;
    }

    if (buf.a_type == AT_NULL) break;

    v++;
  }

  if (entry_addr == 0) {
    LOGE("failed to get entry");
    free_maps(map);

    return false;
  }

  uintptr_t break_addr = (uintptr_t)((intptr_t)(-0x0F & ~1) | (intptr_t)((uintptr_t)entry_addr & 1));
  if (write_proc(pid, (uintptr_t)addr_of_entry_addr, &break_addr, sizeof(break_addr)) != (ssize_t)sizeof(break_addr)) {
    free_maps(map);
    return false;
  }

  ptrace(PTRACE_CONT, pid, 0, 0);

  int status;
  wait_for_trace(pid, &status, __WALL);
  if (WIFSTOPPED(status) && WSTOPSIG(status) == SIGSEGV) {
    if (!get_regs(pid, &regs)) {
      free_maps(map);
      return false;
    }

    if (((uintptr_t)regs.REG_IP & ~(uintptr_t)1) != ((uintptr_t)break_addr & ~(uintptr_t)1)) {
      LOGE("stopped at unknown addr %p", (void *) regs.REG_IP);
      free_maps(map);

      return false;
    }

    /* INFO: The linker has been initialized now, we can do dlopen */
    LOGD("stopped at entry");

    /* INFO: Restore entry address */
    if (write_proc(pid, (uintptr_t) addr_of_entry_addr, &entry_addr, sizeof(entry_addr)) != (ssize_t)sizeof(entry_addr)) {
      free_maps(map);
      return false;
    }

    /* INFO: Backup registers */
    struct user_regs_struct backup;
    memcpy(&backup, &regs, sizeof(regs));

    free_maps(map);

    map = parse_maps(pid_str);
    if (!map) {
      LOGE("failed to parse remote maps");

      return false;
    }

    struct maps_info *local_map = parse_maps("self");
    if (!local_map) {
      LOGE("failed to parse local maps");
      free_maps(map);

      return false;
    }

    void *libc_return_addr = find_module_return_addr(map, "libc.so");
    LOGD("libc return addr %p", libc_return_addr);
    if (libc_return_addr == NULL) {
      LOGE("libc return address not found");
      free_maps(local_map);
      free_maps(map);

      return false;
    }

    uintptr_t remote_base = 0;
    size_t remote_size = 0;
    uintptr_t injector_entry = 0;

    if (!remote_csoloader_load_and_resolve_entry(pid, &regs, map, local_map, lib_path, &remote_base, &remote_size, &injector_entry)) {
      LOGE("remote CSOLoader mapping failed");

      free_maps(local_map);
      free_maps(map);

      return false;
    }

    free_maps(local_map);
    uintptr_t syscall_gadget = find_syscall_gadget(pid, map);
    free_maps(map);

    /* INFO: Linux had a bug where in some paths ptrace_message would not be cleared (#191, #171).
               For Linux 5.3+, it can be fixed with a stop + resume. However, older kernels require
               a seccomp filter to be fixed.
               A seccomp filter can be detected because there's a hardcoded limit for how many
               can be set. So check whether a stale message is actually present before installing one. */
    unsigned long ptrace_msg = 0;
    if (ptrace(PTRACE_GETEVENTMSG, pid, 0, &ptrace_msg) == -1) {
      PLOGE("Failed to get ptrace message");
      if (syscall_gadget && remote_base && remote_size) {
        long uargs[2] = { (long)remote_base, (long)remote_size };
        remote_syscall(pid, &regs, syscall_gadget, SYS_munmap, uargs, 2);
      }
      backup.REG_IP = (long)entry_addr;
      (void)set_regs(pid, &backup);

      return false;
    }

    LOGD("ptrace message: %lu", ptrace_msg);

    long args[4];
    args[0] = (long)remote_base;
    args[1] = (long)remote_size;
    args[2] = 0; /* INFO: tango_flag */
    args[3] = ptrace_msg != 0 ? 1 : 0; /* INFO: clear_ptrace_msg */

    remote_call(pid, &regs, injector_entry, (uintptr_t)libc_return_addr, args, 4);

    /* INFO: remote_call uses a deliberate SIGSEGV on an invalid return address to regain control.
               If the call faults elsewhere (e.g., inside injector code), REG_IP won't match. */
    bool injector_ok = ((uintptr_t)regs.REG_IP == (uintptr_t)libc_return_addr);
    if (!injector_ok) {
      char stopped_region[1024];
      struct maps_info *map_after = parse_maps(pid_str);
      if (map_after) {
        get_addr_mem_region(map_after, (uintptr_t)regs.REG_IP, stopped_region, sizeof(stopped_region));

        free_maps(map_after);
      } else {
        snprintf(stopped_region, sizeof(stopped_region), "<maps unavailable>");
      }

      LOGE("injector entry faulted at %p (%s)", (void *)regs.REG_IP, stopped_region);

      /* INFO: Restore registers before reporting failure. */
      backup.REG_IP = (long)entry_addr;

      (void)set_regs(pid, &backup);

      return false;
    }

    /* INFO: Reset pc to entry */
    backup.REG_IP = (long) entry_addr;
    LOGD("invoke entry");

    /* INFO: Restore registers */
    if (!set_regs(pid, &backup)) return false;

    return true;
  } else {
    char status_str[64];
    parse_status(status, status_str, sizeof(status_str));

    LOGE("stopped by other reason: %s", status_str);
    free_maps(map);
  }

  return false;
}

#define STOPPED_WITH(sig, event) (WIFSTOPPED(status) && WSTOPSIG(status) == (sig) && (status >> 16) == (event))
#define WAIT_OR_DIE wait_for_trace(pid, &status, __WALL);
#define CONT_OR_DIE                           \
  if (ptrace(PTRACE_CONT, pid, 0, 0) == -1) { \
    PLOGE("cont");                            \
                                              \
    return false;                             \
  }

bool trace_zygote(int pid) {
  LOGI("start tracing %d (tracer %d)", pid, getpid());

  int status;

  struct kernel_version version = parse_kversion();
  if (version.major > 3 || (version.major == 3 && version.minor >= 8)) {
    if (ptrace(PTRACE_SEIZE, pid, 0, PTRACE_O_EXITKILL | PTRACE_O_TRACESECCOMP) == -1) {
      PLOGE("seize");

      return false;
    }

    WAIT_OR_DIE;
  } else {
    if (ptrace(PTRACE_SEIZE, pid, 0, 0) == -1) {
      PLOGE("seize");

      return false;
    }

    WAIT_OR_DIE;
  }

  if (STOPPED_WITH(SIGSTOP, 0)) {
    ptrace(PTRACE_CONT, pid, 0, SIGSTOP);
    WAIT_OR_DIE;
  }

  if (STOPPED_WITH(SIGSTOP, PTRACE_EVENT_STOP)) {
    char *lib_path = ZN_MODULE_DIR "/lib64/libzygisk.so";
    if (!inject_on_main(pid, lib_path)) {
      LOGE("failed to inject");

      return false;
    }

    LOGD("inject done, continue process");
    if (kill(pid, SIGCONT)) {
      PLOGE("kill");

      return false;
    }

    CONT_OR_DIE
    WAIT_OR_DIE

    if (STOPPED_WITH(SIGTRAP, PTRACE_EVENT_STOP)) {
      CONT_OR_DIE
      WAIT_OR_DIE

      if (STOPPED_WITH(SIGCONT, 0)) {
        LOGD("received SIGCONT");

        /* INFO: Due to kernel bugs, fixed in 5.16+, ptrace_message (msg of
             PTRACE_GETEVENTMSG) may not represent the current state of
             the process. Because we set some options, which alters the
             ptrace_message, we need to call PTRACE_SYSCALL to reset the
             ptrace_message to 0, the default/normal state.
        */
        ptrace(PTRACE_SYSCALL, pid, 0, 0);

        WAIT_OR_DIE

        ptrace(PTRACE_DETACH, pid, 0, SIGCONT);
      }
    } else {
      char status_str[64];
      parse_status(status, status_str, sizeof(status_str));

      LOGE("unknown state %s, not SIGTRAP + EVENT_STOP", status_str);

      ptrace(PTRACE_DETACH, pid, 0, 0);

      return false;
    }
  } else {
    char status_str[64];
    parse_status(status, status_str, sizeof(status_str));

    LOGE("unknown state %s, not SIGSTOP + EVENT_STOP", status_str);

    ptrace(PTRACE_DETACH, pid, 0, 0);

    return false;
  }

  return true;
}

bool trace_zn_target(int pid, const char *program) {
  LOGI("start tracing ZN target %d (%s) (tracer %d)", pid, program, getpid());

  int status;

  struct kernel_version version = parse_kversion();
  if (version.major > 3 || (version.major == 3 && version.minor >= 8)) {
    /* INFO: No EXITKILL: if the tracer dies mid-injection the boot-critical target must survive. */
    if (ptrace(PTRACE_SEIZE, pid, 0, PTRACE_O_TRACESECCOMP) == -1) {
      PLOGE("seize zn");
      kill(pid, SIGCONT); /* INFO: do not leave the target in the group-stop the monitor created */

      return false;
    }

    WAIT_OR_DIE
  } else {
    if (ptrace(PTRACE_SEIZE, pid, 0, 0) == -1) {
      PLOGE("seize zn");
      kill(pid, SIGCONT); /* INFO: do not leave the target in the group-stop the monitor created */

      return false;
    }

    WAIT_OR_DIE
  }

  if (STOPPED_WITH(SIGSTOP, 0)) {
    ptrace(PTRACE_CONT, pid, 0, SIGSTOP);
    WAIT_OR_DIE;
  }

  if (!STOPPED_WITH(SIGSTOP, PTRACE_EVENT_STOP)) {
    char status_str[64];
    parse_status(status, status_str, sizeof(status_str));

    LOGE("zn: unknown state %s, not SIGSTOP + EVENT_STOP", status_str);

    ptrace(PTRACE_DETACH, pid, 0, SIGCONT);

    return false;
  }

  const char *loader_path = ZN_MODULE_DIR "/lib64/libzygisk_zn.so";
#ifdef ZN_TEST_HOOKS
  /* INFO: Test hook only; compiled out of production builds. */
  const char *override = getenv("ZN_LOADER_PATH_OVERRIDE");
  if (override) loader_path = override;
#endif

  bool injected = inject_zn_on_main(pid, loader_path, program);
  if (!injected) {
    LOGE("zn: injection failed for %d (%s)", pid, program);

    ptrace(PTRACE_DETACH, pid, 0, SIGCONT);

    return false;
  }

  LOGD("zn: inject done, detaching %d", pid);

  /* INFO: Target is already stopped with restored registers (REG_IP = entry_addr).
             Detach directly instead of waiting for a process-directed SIGCONT, which
             can be delivered to a background thread spawned by the loader (e.g.
             hyos_spawner's broker_thread) and leave trace-zn stuck in waitpid forever. */
  if (ptrace(PTRACE_DETACH, pid, 0, 0) == -1) {
    PLOGE("detach zn");
    ptrace(PTRACE_DETACH, pid, 0, SIGCONT);
  }
  kill(pid, SIGCONT);

  return true;
}
