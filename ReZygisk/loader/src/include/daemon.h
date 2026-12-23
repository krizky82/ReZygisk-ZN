#ifndef DAEMON_H
#define DAEMON_H

#include "zn_paths.h"
#include <stdbool.h>

#include <unistd.h>

enum rezygiskd_actions {
  ZygoteInjected = 0,
  GetProcessFlags = 1,
  GetInfo = 2,
  ReadModules = 3,
  RequestCompanionSocket = 4,
  GetModuleDir = 5,
  ZygoteRestart = 6,
  UpdateMountNamespace = 7,
  RemoveModule = 8,
  StartZnCompanion = 9,
  RequestZnCompanionSocket = 10,
  RegisterZnChannel = 11,
  RequestZnCompanionConnect = 12,
  ReportZnStatus = 13
};

struct zygisk_modules {
  char **modules;
  size_t modules_count;
};

enum root_impl {
  ROOT_IMPL_NONE,
  ROOT_IMPL_APATCH,
  ROOT_IMPL_KERNELSU,
  ROOT_IMPL_MAGISK
};

struct rezygisk_info {
  struct zygisk_modules modules;
  enum root_impl root_impl;
  pid_t pid;
  bool running;
};

enum mount_namespace_state {
  Clean,
  Mounted
};

#define TMP_PATH ZN_STATE_DIR

static inline const char *rezygiskd_get_path() {
  return TMP_PATH;
}

int rezygiskd_connect(uint8_t retry);

bool rezygiskd_zygote_injected();

uint32_t rezygiskd_get_process_flags(uid_t uid, const char *const process);

void rezygiskd_get_info(struct rezygisk_info *info);

void free_rezygisk_info(struct rezygisk_info *info);

bool rezygiskd_read_modules(struct zygisk_modules *modules);

void free_modules(struct zygisk_modules *modules);

int rezygiskd_connect_companion(size_t index);

int rezygiskd_start_zn_companion(const char *id, int lib_fd, const char *lib_rel);

int rezygiskd_connect_zn_companion(const char *id);

/* INFO: Ask the daemon to connect to abstract socket `abs_name` (listener owned by an app
           child) and hand that connection to the module companion `id`. */
bool rezygiskd_zn_companion_connect(const char *id, const char *abs_name);

int rezygiskd_register_zn_channel(pid_t pid, const char *id);

void rezygiskd_report_zn_status(const char *id, uint8_t ok, const char *detail);

int rezygiskd_get_module_dir(size_t index);

void rezygiskd_zygote_restart();

bool rezygiskd_update_mns(enum mount_namespace_state nms_state, char *buf, size_t buf_size);

bool rezygiskd_remove_module(size_t index);

#endif /* DAEMON_H */
