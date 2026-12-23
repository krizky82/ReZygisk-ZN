#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "daemon.h"
#include "monitor.h"

static bool parse_pid(const char *s, int *out) {
  if (!s || !s[0]) return false;
  char *end = NULL;
  long v = strtol(s, &end, 10);
  if (end == s || *end != '\0' || v <= 1 || v > INT_MAX) return false;
  *out = (int)v;
  return true;
}

int main(int argc, char **argv) {
  printf("The ReZygisk Tracer %s\n\n", ZKSU_VERSION);

  if (argc >= 2 && strcmp(argv[1], "monitor") == 0) {
    init_monitor();

    return 0;
  } else if (argc >= 3 && strcmp(argv[1], "trace") == 0) {
      int pid = 0;
      if (!parse_pid(argv[2], &pid)) {
        printf("[ReZygisk]: invalid pid %s\n", argv[2]);

        return 1;
      }

      bool do_restart = false;

      for (int i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--restart") == 0) do_restart = true;
      }

      if (do_restart) rezygiskd_zygote_restart();

      if (!trace_zygote(pid)) {
        kill(pid, SIGKILL);

        return 1;
      }

      return 0;
  } else if (argc >= 4 && strcmp(argv[1], "trace-zn") == 0) {
      int pid = 0;
      const char *program = argv[3];

      if (!parse_pid(argv[2], &pid)) {
        printf("[ReZygisk]: invalid pid %s\n", argv[2]);

        return 1;
      }

      if (!trace_zn_target(pid, program)) {
        /* INFO: Never SIGKILL a ZN target; it is a live system process. The
                   detach in trace_zn_target already resumed it with SIGCONT. */
        return 1;
      }

      return 0;
  } else if (argc >= 2 && strcmp(argv[1], "ctl") == 0) {
    enum rezygiskd_command command;

    if (argc >= 3 && strcmp(argv[2], "start") == 0) command = START;
    else if (argc >= 3 && strcmp(argv[2], "stop") == 0) command = STOP;
    else if (argc >= 3 && strcmp(argv[2], "exit") == 0) command = EXIT;
    else if (argc >= 3 && strcmp(argv[2], "reload") == 0) command = RELOAD;
    else if (argc >= 3 && strcmp(argv[2], "release-kexec") == 0) command = RELEASE_KEXEC;
    else if (argc >= 3 && strcmp(argv[2], "acquire-kexec") == 0) command = ACQUIRE_KEXEC;
    else {
      printf("[ReZygisk]: Usage: %s ctl <start|stop|exit|reload|release-kexec|acquire-kexec>\n", argv[0]);

      return 1;
    }

    if (send_control_command(command) == -1) {
      printf("[ReZygisk]: Failed to send the command, is the daemon running?\n");

      return 1;
    }

    printf("[ReZygisk]: command sent\n");

    return 0;
  } else if (argc >= 2 && strcmp(argv[1], "version") == 0) {
    /* INFO: Noop*/

    return 0;
  } else if (argc >= 2 && strcmp(argv[1], "info") == 0) {
    struct rezygisk_info info = { 0 };
    rezygiskd_get_info(&info);
    if (!info.running) {
      printf("Daemon is not running\n");

      return 1;
    }

    printf("Daemon process PID: %d\n", info.pid);

    switch (info.root_impl) {
      case ROOT_IMPL_NONE: {
        printf("Root implementation: none\n");

        break;
      }
      case ROOT_IMPL_APATCH: {
        printf("Root implementation: APatch\n");

        break;
      }
      case ROOT_IMPL_KERNELSU: {
        printf("Root implementation: KernelSU\n");

        break;
      }
      case ROOT_IMPL_MAGISK: {
        printf("Root implementation: Magisk\n");

        break;
      }
    }

    if (info.modules.modules_count != 0) {
      printf("Modules: %zu\n", info.modules.modules_count);

      for (size_t i = 0; i < info.modules.modules_count; i++) {
        printf(" - %s\n", info.modules.modules[i]);
      }
    } else {
      printf("Modules: N/A\n");
    }

    free_rezygisk_info(&info);

    return 0;
  } else {
    printf(
      "Available commands:\n"
      " - monitor\n"
      " - trace <pid> [--restart]\n"
      " - ctl <start|stop|exit>\n"
      " - version: Shows the version of ReZygisk.\n"
      " - info: Shows information about the created daemon/injection.\n"
      "\n"
      "<...>: Obligatory\n"
      "[...]: Optional\n");

    return 1;
  }
}
