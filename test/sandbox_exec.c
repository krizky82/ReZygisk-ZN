/* Run a command with an empty tmpfs over /data/adb in a PRIVATE mount namespace.
   Refuses to run if isolation can't be proven. Usage: sandbox_exec cmd args... */
#define _GNU_SOURCE
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mount.h>

static int count_adb_tmpfs(const char *mountinfo) {
  FILE *f = fopen(mountinfo, "r"); if (!f) return -1;
  char line[1024]; int n = 0;
  while (fgets(line, sizeof line, f))
    if (strstr(line, " /data/adb ") && strstr(line, " - tmpfs ")) n++;
  fclose(f); return n;
}

static int any_shared(void) {
  FILE *f = fopen("/proc/self/mountinfo", "r"); if (!f) return 1;
  char line[1024]; int shared = 0;
  while (fgets(line, sizeof line, f)) if (strstr(line, " shared:")) { shared = 1; break; }
  fclose(f); return shared;
}

int main(int argc, char **argv) {
  if (argc < 2) { fprintf(stderr, "usage: %s cmd...\n", argv[0]); return 2; }
  int before = count_adb_tmpfs("/proc/1/mountinfo");
  if (unshare(CLONE_NEWNS)) { perror("unshare"); return 1; }
  if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) { perror("make-rprivate"); return 1; }
  if (any_shared()) { fprintf(stderr, "sandbox: namespace still has shared mounts; refusing\n"); return 1; }
  if (mount("tmpfs", "/data/adb", "tmpfs", 0, "mode=0700")) { perror("mount tmpfs"); return 1; }
  if (count_adb_tmpfs("/proc/1/mountinfo") != before) {
    fprintf(stderr, "sandbox: LEAKED to init namespace; undoing\n");
    umount2("/data/adb", MNT_DETACH); return 1;
  }
  fprintf(stderr, "sandbox: private /data/adb tmpfs ok\n");
  execvp(argv[1], argv + 1); perror("exec"); return 127;
}
