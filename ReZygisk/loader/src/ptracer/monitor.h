#ifndef MONITOR_H
#define MONITOR_H

#include <stdbool.h>

void init_monitor();

bool trace_zygote(int pid);

/* INFO: Native Zygisk Next injection into a non-zygote target that the monitor
           detached in group-stop (SIGSTOP). `program` is the exec'd path. */
bool trace_zn_target(int pid, const char *program);

enum rezygiskd_command {
  START = 1,
  STOP = 2,
  EXIT = 3,

  /* sent from daemon */
  ZYGOTE64_INJECTED = 4,
  ZYGOTE32_INJECTED = 5,
  DAEMON64_SET_INFO = 6,
  DAEMON32_SET_INFO = 7,
  DAEMON64_SET_ERROR_INFO = 8,
  DAEMON32_SET_ERROR_INFO = 9,

  /* resync kernel exec trigger target rules */
  RELOAD = 10,

  /* hand /dev/zn_exec back so zn_spoof can be rmmod'ed (fall back to tracing init) */
  RELEASE_KEXEC = 11,
  /* re-open /dev/zn_exec after zn_spoof was loaded again */
  ACQUIRE_KEXEC = 12
};

int send_control_command(enum rezygiskd_command cmd);

#endif /* MONITOR_H */