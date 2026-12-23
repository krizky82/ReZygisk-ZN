#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <errno.h>
#include <stddef.h>
#include <sys/time.h>

#include <linux/un.h>
#include <sys/socket.h>

#include "logging.h"
#include "misc.h"
#include "socket_utils.h"

#include "daemon.h"
#include "zn_loader_abi.h"

#define SOCKET_FILE_NAME LP_SELECT("cp32", "cp64") ".sock"

#define RZ_CLIENT_TIMEOUT_SEC 12

static void rezygiskd_clear_timeouts(int fd) {
  struct timeval tv = { .tv_sec = 0, .tv_usec = 0 };
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

int rezygiskd_connect(uint8_t retry) {
  const char *sock_path = TMP_PATH "/" SOCKET_FILE_NAME;

  struct sockaddr_un addr = {
    .sun_family = AF_UNIX,
    .sun_path = { 0 }
  };

  /*
    INFO: Application must assume that sun_path can hold _POSIX_PATH_MAX characters.

    Sources:
     - https://pubs.opengroup.org/onlinepubs/009696699/basedefs/sys/un.h.html
  */
  int n = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
  if (n <= 0 || (size_t)n >= sizeof(addr.sun_path)) return -1;
  socklen_t socklen = sizeof(addr);

  unsigned int attempts = retry ? (unsigned int)retry : 1u;
  while (attempts > 0) {
    attempts--;
    int fd = socket(PF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd == -1) {
      PLOGE("socket create");

      return -1;
    }

    int ret = connect(fd, (struct sockaddr *)&addr, socklen);
    if (ret == 0) {
      /* INFO: Bound every daemon round-trip so a wedged daemon can never stall a
                 boot-critical process. Callers that hand the fd to a module clear it
                 again with rezygiskd_clear_timeouts(). */
      struct timeval tv = { .tv_sec = RZ_CLIENT_TIMEOUT_SEC, .tv_usec = 0 };
      setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
      setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

      return fd;
    }

    close(fd);

    if (attempts > 0) {
      PLOGE("Failed to connect to ReZygiskd, retrying...");

      sleep(1);
    }
  }

  return -1;
}

/* TODO: We should unify all of those */
#define safe_write(fn, name, ret_type)             \
  if (fn == -1) {                                  \
    LOGE("Failed to write " name " to ReZygiskd"); \
                                                   \
    close(fd);                                     \
                                                   \
    ret_type;                                      \
  }

#define safe_read(fn, name, ret_type)               \
  if (fn == -1) {                                   \
    LOGE("Failed to read " name " from ReZygiskd"); \
                                                    \
    close(fd);                                      \
                                                    \
    ret_type;                                       \
  }

bool rezygiskd_zygote_injected() {
  int fd = rezygiskd_connect(5);
  if (fd == -1) {
    PLOGE("connection to ReZygiskd");

    return false;
  }

  safe_write(write_uint8_t(fd, (uint8_t)ZygoteInjected), "ZygoteInjected action", return false);

  close(fd);

  return true;
}

uint32_t rezygiskd_get_process_flags(uid_t uid, const char *const process) {
  int fd = rezygiskd_connect(1);
  if (fd == -1) {
    PLOGE("connection to ReZygiskd");

    return 0;
  }

  safe_write(write_uint8_t(fd, (uint8_t)GetProcessFlags), "GetProcessFlags action", return 0);
  safe_write(write_uint32_t(fd, (uint32_t)uid), "uid", return 0);
  safe_write(write_string(fd, process), "process name", return 0);

  uint32_t res = 0;
  safe_read(read_uint32_t(fd, &res), "process flags", return 0);

  close(fd);

  return res;
}

void rezygiskd_get_info(struct rezygisk_info *info) {
  memset(info, 0, sizeof(*info));

  int fd = rezygiskd_connect(1);
  if (fd == -1) {
    PLOGE("connection to ReZygiskd");

    return;
  }

  safe_write(write_uint8_t(fd, (uint8_t)GetInfo), "GetInfo action", return);

  uint32_t flags = 0;
  safe_read(read_uint32_t(fd, &flags), "info flags", return);

  if (flags & (1 << 28)) info->root_impl = ROOT_IMPL_APATCH;
  else if (flags & (1 << 29)) info->root_impl = ROOT_IMPL_KERNELSU;
  else if (flags & (1 << 30)) info->root_impl = ROOT_IMPL_MAGISK;
  else info->root_impl = ROOT_IMPL_NONE;

  safe_read(read_uint32_t(fd, (uint32_t *)&info->pid), "pid", return);
  info->running = true;

  safe_read(read_size_t(fd, &info->modules.modules_count), "modules count", return);
  if (info->modules.modules_count == 0 || info->modules.modules_count > 1024) {
    info->modules.modules = NULL;
    if (info->modules.modules_count > 1024) info->modules.modules_count = 0;

    close(fd);

    return;
  }

  info->modules.modules = (char **)calloc(info->modules.modules_count, sizeof(char *));
  if (!info->modules.modules) {
    PLOGE("allocating modules name memory");

    info->modules.modules_count = 0;

    close(fd);

    return;
  }

  for (size_t i = 0; i < info->modules.modules_count; i++) {
    char *module_name = read_string(fd);
    if (module_name == NULL) {
      PLOGE("reading module name");

      goto info_cleanup;
    }

    char module_path[PATH_MAX];
    snprintf(module_path, sizeof(module_path), "/data/adb/modules/%s/module.prop", module_name);

    free(module_name);

    FILE *module_prop = fopen(module_path, "re");
    if (!module_prop) {
      PLOGE("failed to open module prop file %s", module_path);

      goto info_cleanup;
    }

    info->modules.modules[i] = NULL;

    char line[1024];
    while (fgets(line, sizeof(line), module_prop) != NULL) {
      if (strncmp(line, "name=", strlen("name=")) != 0) continue;

      size_t name_len = strlen(line + strlen("name="));
      while (name_len > 0 && (line[strlen("name=") + name_len - 1] == '\n' || line[strlen("name=") + name_len - 1] == '\r')) {
        name_len--;
      }
      if (name_len == 0) {
        LOGE("Invalid module name in %s", module_path);

        fclose(module_prop);

        goto info_cleanup;
      }

      info->modules.modules[i] = strndup(line + strlen("name="), name_len);
      if (info->modules.modules[i] == NULL) {
        PLOGE("allocate memory for module name from %s", module_path);

        fclose(module_prop);

        goto info_cleanup;
      }

      break;
    }

    if (info->modules.modules[i] == NULL) {
      PLOGE("failed to read module name from %s", module_path);

      fclose(module_prop);

      goto info_cleanup;
    }

    fclose(module_prop);

    continue;

    info_cleanup:
      info->modules.modules_count = i;
      free_rezygisk_info(info);

      break;
  }

  close(fd);
}

void free_rezygisk_info(struct rezygisk_info *info) {
  for (size_t i = 0; i < info->modules.modules_count; i++) {
    free(info->modules.modules[i]);
  }

  free(info->modules.modules);
  info->modules.modules = NULL;
  info->modules.modules_count = 0;
}

bool rezygiskd_read_modules(struct zygisk_modules *modules) {
  int fd = rezygiskd_connect(1);
  if (fd == -1) {
    PLOGE("connection to ReZygiskd");

    return false;
  }

  safe_write(write_uint8_t(fd, (uint8_t)ReadModules), "ReadModules action", return false);

  size_t len = 0;
  safe_read(read_size_t(fd, &len), "modules count", return false);

  if (len == 0) {
    modules->modules = NULL;
    modules->modules_count = 0;
    close(fd);
    return true;
  }
  if (len > 1024) {
    LOGE("rezygiskd_read_modules: unreasonable count %zu", len);
    close(fd);
    return false;
  }

  modules->modules = calloc(len, sizeof(char *));
  if (!modules->modules) {
    PLOGE("allocating modules name memory");

    close(fd);

    return false;
  }
  modules->modules_count = len;

  for (size_t i = 0; i < len; i++) {
    char *lib_path = read_string(fd);
    if (!lib_path) {
      PLOGE("reading module lib_path");

      modules->modules_count = i;
      free_modules(modules);

      close(fd);

      return false;
    }

    modules->modules[i] = lib_path;
  }

  close(fd);

  return true;
}

void free_modules(struct zygisk_modules *modules) {
  for (size_t i = 0; i < modules->modules_count; i++) {
    free(modules->modules[i]);
  }

  free(modules->modules);
  modules->modules = NULL;
  modules->modules_count = 0;
}

int rezygiskd_connect_companion(size_t index) {
  int fd = rezygiskd_connect(1);
  if (fd == -1) {
    PLOGE("connection to ReZygiskd");

    return -1;
  }

  safe_write(write_uint8_t(fd, (uint8_t)RequestCompanionSocket), "RequestCompanionSocket action", return -1);
  safe_write(write_size_t(fd, index), "companion index", return -1);

  uint8_t res = 0;
  safe_read(read_uint8_t(fd, &res), "companion socket result", return -1);

  if (res == 1) {
    rezygiskd_clear_timeouts(fd);

    return fd;
  } else {
    close(fd);

    return -1;
  }
}

int rezygiskd_start_zn_companion(const char *id, int lib_fd, const char *lib_rel) {
  int fd = rezygiskd_connect(1);
  if (fd == -1) {
    PLOGE("connection to ReZygiskd");

    return -1;
  }

  safe_write(write_uint8_t(fd, (uint8_t)StartZnCompanion), "StartZnCompanion action", return -1);
  safe_write(write_uint8_t(fd, 1), "StartZnCompanion version", return -1);
  safe_write(write_string(fd, id), "ZN companion id", return -1);
  safe_write(write_string(fd, lib_rel ? lib_rel : ""), "ZN companion library rel", return -1);
  safe_write(write_fd(fd, lib_fd), "ZN companion library fd", return -1);

  uint8_t res = 0;
  safe_read(read_uint8_t(fd, &res), "ZN companion start result", return -1);

  close(fd);

  return res == 1 ? 0 : -1;
}

int rezygiskd_connect_zn_companion(const char *id) {
  int fd = rezygiskd_connect(1);
  if (fd == -1) {
    PLOGE("connection to ReZygiskd");

    return -1;
  }

  safe_write(write_uint8_t(fd, (uint8_t)RequestZnCompanionSocket), "RequestZnCompanionSocket action", return -1);
  safe_write(write_string(fd, id), "ZN companion id", return -1);

  uint8_t res = 0;
  safe_read(read_uint8_t(fd, &res), "ZN companion socket result", return -1);

  if (res == 1) {
    rezygiskd_clear_timeouts(fd);

    return fd;
  }

  close(fd);

  return -1;
}

int rezygiskd_register_zn_channel(pid_t pid, const char *id) {
  int fd = rezygiskd_connect(1);
  if (fd == -1) return -1;

  if (write_uint8_t(fd, (uint8_t)RegisterZnChannel) == -1 ||
      write_uint32_t(fd, (uint32_t)pid) == -1 ||
      write_string(fd, id) == -1) {
    LOGE("failed to send ZN channel registration");
    close(fd);

    return -1;
  }

  uint8_t res = 0;
  if (read_uint8_t(fd, &res) == -1 || res != 1) {
    close(fd);

    return -1;
  }

  close(fd);

  return 0;
}

void rezygiskd_report_zn_status(const char *id, uint8_t ok, const char *detail) {
  int fd = rezygiskd_connect(1);
  if (fd == -1) return;

  (void)write_uint8_t(fd, (uint8_t)ReportZnStatus);
  (void)write_string(fd, id ? id : "");
  (void)write_uint8_t(fd, ok);
  (void)write_string(fd, detail ? detail : "");

  close(fd);
}

int rezygiskd_get_module_dir(size_t index) {
  int fd = rezygiskd_connect(1);
  if (fd == -1) {
    PLOGE("connection to ReZygiskd");

    return -1;
  }

  safe_write(write_uint8_t(fd, (uint8_t)GetModuleDir), "GetModuleDir action", return -1);
  safe_write(write_size_t(fd, index), "module index", return -1);

  int dirfd = read_fd(fd);

  close(fd);

  return dirfd;
}

void rezygiskd_zygote_restart() {
  int fd = rezygiskd_connect(1);
  if (fd == -1) {
    if (errno == ENOENT) LOGD("Failed to connect to connect, file nonexistent (ReZygiskd not running?)");
    else PLOGE("connection to ReZygiskd");

    return;
  }

  safe_write(write_uint8_t(fd, (uint8_t)ZygoteRestart), "ZygoteRestart action", return);

  close(fd);
}

bool rezygiskd_update_mns(enum mount_namespace_state nms_state, char *buf, size_t buf_size) {
  int fd = rezygiskd_connect(1);
  if (fd == -1) {
    PLOGE("connection to ReZygiskd");

    return false;
  }

  safe_write(write_uint8_t(fd, (uint8_t)UpdateMountNamespace), "UpdateMountNamespace action", return false);
  safe_write(write_uint32_t(fd, (uint32_t)getpid()), "pid", return false);
  safe_write(write_uint8_t(fd, (uint8_t)nms_state), "mount namespace state", return false);

  uint32_t target_pid = 0;
  safe_read(read_uint32_t(fd, &target_pid), "target pid", return false);

  uint32_t target_fd = 0;
  safe_read(read_uint32_t(fd, &target_fd), "target fd", return false);

  if (target_fd == 0) {
    LOGE("Failed to get target fd");

    close(fd);

    return false;
  }

  snprintf(buf, buf_size, "/proc/%u/fd/%u", target_pid, target_fd);

  close(fd);

  return true;
}

bool rezygiskd_remove_module(size_t index) {
  int fd = rezygiskd_connect(1);
  if (fd == -1) {
    PLOGE("connection to ReZygiskd");

    return false;
  }

  safe_write(write_uint8_t(fd, (uint8_t)RemoveModule), "RemoveModule action", return false);
  safe_write(write_size_t(fd, index), "module index", return false);

  uint8_t res = 0;
  safe_read(read_uint8_t(fd, &res), "remove module result", return false);

  close(fd);

  return res == 1;
}

#undef safe_read
#undef safe_write

bool rezygiskd_zn_companion_connect(const char *id, const char *abs_name) {
  int fd = rezygiskd_connect(1);
  if (fd == -1) return false;

  /* The daemon may try three SELinux labels and a companion respawn before replying. */
  struct timeval tv = { .tv_sec = 14, .tv_usec = 0 };
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

  uint8_t res = 0;
  bool ok = write_uint8_t(fd, (uint8_t)RequestZnCompanionConnect) != -1 && write_string(fd, id) != -1 &&
            write_string(fd, abs_name) != -1 && read_uint8_t(fd, &res) != -1 && res == 1;
  close(fd);

  return ok;
}
