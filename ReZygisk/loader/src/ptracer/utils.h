#ifndef UTILS_H
#define UTILS_H

#include <stdbool.h>

#include <unistd.h>
#include <sys/ptrace.h>

#include "misc.h"

/* Redefining logging macros with different tag */
#ifndef LOG_TAG
  #define LOG_TAG "zygisk-ptrace" LP_SELECT("32", "64")
#endif

#include "logging.h"

#ifndef __aarch64__
  #error "arm64-v8a (aarch64) only"
#endif

#define REG_SP sp
#define REG_IP pc
#define REG_RET regs[0]
#define REG_SYSNR regs[8]

ssize_t write_proc(int pid, uintptr_t remote_addr, const void *buf, size_t len);

ssize_t read_proc(int pid, uintptr_t remote_addr, void *buf, size_t len);

bool get_regs(int pid, struct user_regs_struct *regs);

bool set_regs(int pid, struct user_regs_struct *regs);

void get_addr_mem_region(struct maps_info *map, uintptr_t addr, char *buf, size_t buf_size);

const char *position_after(const char *str, const char needle);

void *find_module_return_addr(struct maps_info *map, const char *suffix);

void *find_module_base(struct maps_info *map, const char *file);

void *find_func_addr(struct maps_info *local_info, struct maps_info *remote_info, const char *module, const char *func);

void align_stack(struct user_regs_struct *regs, long preserve);

uintptr_t remote_call(int pid, struct user_regs_struct *regs, uintptr_t func_addr, uintptr_t return_addr, long *args, size_t args_size);

/* INFO: Like remote_call, but while the u32 at guard_flag_addr in the target is 1, a fault
           signal (SIGSEGV/SIGBUS/SIGILL/SIGFPE/SIGABRT) that is not the deliberate return is
           delivered to the target so its own handler can recover. */
uintptr_t remote_call_guarded(int pid, struct user_regs_struct *regs, uintptr_t func_addr, uintptr_t return_addr, long *args, size_t args_size, uintptr_t guard_flag_addr);

long remote_syscall(int pid, struct user_regs_struct *regs, uintptr_t syscall_gadget, long sysnr, long *args, size_t args_size);

uintptr_t find_syscall_gadget(int pid, struct maps_info *remote_map);

bool wait_for_ptrace_syscall_stop(int pid, int *status);

uint64_t monotonic_us(void);

void backoff_nanosleep(int *polls);

int fork_dont_care();

void wait_for_trace(int pid, int *status, int flags);

void parse_status(int status, char *buf, size_t len);

bool tracee_skip_syscall(int pid);

#define WPTEVENT(x) (x >> 16)

#define CASE_CONST_RETURN(x) case x: return #x;

static inline const char *parse_ptrace_event(int status) {
  status = status >> 16;

  switch (status) {
    CASE_CONST_RETURN(PTRACE_EVENT_FORK)
    CASE_CONST_RETURN(PTRACE_EVENT_VFORK)
    CASE_CONST_RETURN(PTRACE_EVENT_CLONE)
    CASE_CONST_RETURN(PTRACE_EVENT_EXEC)
    CASE_CONST_RETURN(PTRACE_EVENT_VFORK_DONE)
    CASE_CONST_RETURN(PTRACE_EVENT_EXIT)
    CASE_CONST_RETURN(PTRACE_EVENT_SECCOMP)
    CASE_CONST_RETURN(PTRACE_EVENT_STOP)
    default:
      return "(no event)";
  }
}

static inline const char *sigabbrev_np(int sig) {
  if (sig > 0 && sig < NSIG) return sys_signame[sig];

  return "(unknown)";
}

int get_program(int pid, char *buf, size_t size);

#endif /* UTILS_H */
