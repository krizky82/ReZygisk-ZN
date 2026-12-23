#include "daemon.h"
#include "logging.h"
#include "misc.h"

#include "hook.h"
#include "ptrace_clear.h"

/* INFO: Retained build stamp: libzygisk.so does not pull elf_util.o out of
           libcommon.a, so it needs its own copy for packaging verification. */
__attribute__((used, retain)) const char zksu_loader_build_version[] = ZKSU_VERSION;

__attribute__((visibility("default")))
void entry(void *addr, size_t size, int tango_flag, int clear_ptrace_msg) {
  LOGD("ReZygisk%s library injected, version %s", tango_flag ? " [TANGO]" : "", ZKSU_VERSION);

  start_addr = addr;
  block_size = size;

  LOGD("start plt hooking");
  hook_functions();

  if (clear_ptrace_msg) {
    LOGD("Stale ptrace_message detected, sending seccomp event");

    perform_ptrace_message_clear();
  }

  if (!rezygiskd_zygote_injected()) {
    LOGE("ReZygiskd is not running");

    return;
  }

  LOGD("Zygisk library execution done, addr: %p, size: %zu", addr, size);
}
