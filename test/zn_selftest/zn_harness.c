/* Loads libzygisk_zn.so into this process exactly as the injector would (struct zn_plan +
   exported `entry`) and hands it the self-test module. Run as root. No ptrace, no target
   process is touched. Usage: zn_harness <libzygisk_zn.so> <module.so> */
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "zn_loader_abi.h"

int main(int argc, char **argv) {
  if (argc < 3) { fprintf(stderr, "usage: %s loader.so module.so\n", argv[0]); return 2; }

  void *loader = dlopen(argv[1], RTLD_NOW);
  if (!loader) { fprintf(stderr, "dlopen loader: %s\n", dlerror()); return 1; }

  void (*entry)(void *, size_t, int) = dlsym(loader, "entry");
  if (!entry) { fprintf(stderr, "no entry\n"); return 1; }

  int fd = open(argv[2], O_RDONLY | O_CLOEXEC);
  if (fd < 0) { perror("open module"); return 1; }

  static struct zn_plan plan;
  plan.magic = ZN_PLAN_MAGIC;
  plan.version = ZN_PLAN_VERSION;
  plan.module_count = 1;
  for (int i = 1; i < ZN_MAX_MODULES; i++) plan.modules[i].lib_fd = -1;
  plan.modules[0].lib_fd = fd;
  plan.modules[0].companion = 1;
  snprintf(plan.modules[0].id, sizeof(plan.modules[0].id), "zn_selftest");

  entry(&plan, sizeof(plan), 0);
  puts("harness: entry returned");
  return 0;
}
