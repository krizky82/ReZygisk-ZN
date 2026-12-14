/* Re-registers a ZN companion with the running zygiskd, using the same protocol the loader
   uses at injection (StartZnCompanion). Usage: zn_restart_comp <module-id> <module .so> */
#define LOG_TAG "zn-restart-comp"
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
#include "daemon.h"

int main(int argc, char **argv) {
  if (argc < 3) return 2;
  int fd = open(argv[2], O_RDONLY | O_CLOEXEC);
  if (fd < 0) { perror("open"); return 1; }
  /* A dead companion stays registered until a connect attempt prunes it. */
  int probe = rezygiskd_connect_zn_companion(argv[1]);
  if (probe >= 0) { printf("companion %s is alive; nothing to do\n", argv[1]); close(probe); return 0; }
  int rc = rezygiskd_start_zn_companion(argv[1], fd);
  printf("start_zn_companion(%s) = %d\n", argv[1], rc);
  return rc == 0 ? 0 : 1;
}
