#include <dirent.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>

#include <fcntl.h>
#include <unistd.h>
#include <sys/epoll.h>
#include <sys/mount.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>

#include "daemon.h"
#include "socket_utils.h"
#include "utils.h"

#include "monitor.h"
#include "inject_zn.h"
#include "zn_target.h"
#include "monitor_policy.h"
#include "zn_paths.h"

#include <elf.h>

/* INFO: Pick the ABI-matching tracer for a native ZN target by reading the
           exec'd binary's ELF class. Defaults to 64-bit on any read failure. */
static const char *zn_tracer_for_program(const char *program) {
  unsigned char ident[EI_NIDENT] = { 0 };

  int fd = open(program, O_RDONLY | O_CLOEXEC);
  if (fd >= 0) {
    ssize_t n = read(fd, ident, sizeof(ident));
    close(fd);

    /* INFO: Only the 64-bit loader (lib64/libzygisk_zn.so) is shipped: 32-bit targets are unsupported. */
    if (n >= EI_CLASS + 1 && ident[EI_CLASS] == ELFCLASS32) return NULL;
  }

  return "./bin/zygisk-ptrace64";
}

static int zn_exec_fd = -1;
static void zn_exec_sync_targets(void);
static bool zn_exec_init(void);
static void zn_exec_stop(void);
static bool claim_init_tracer();
static bool kexec_acquire_pending;

#define SOCKET_NAME "init_monitor"

#define STOPPED_WITH(sig, event) (WIFSTOPPED(sigchld_status) && (sigchld_status >> 8 == ((sig) | ((event) << 8))))

#define MONITOR_DIAG_PATH     ZN_STATE_DIR "/monitor_diag.json"
#define MONITOR_DIAG_TMP_PATH ZN_STATE_DIR "/monitor_diag.json.tmp"
#define HANDOFF_STOP_TIMEOUT_MS 2000

static struct {
  uint64_t stops;
  uint64_t stop_total_us;
  uint64_t stop_max_us;
  uint64_t injections;
  uint64_t inject_total_us;
  uint64_t inject_max_us;
  uint64_t timeouts;
} monitor_timing = { 0 };

static uint64_t monotonic_us(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}

static void flush_monitor_timing(void) {
  FILE *f = fopen(MONITOR_DIAG_TMP_PATH, "w");
  if (!f) return;

  uint64_t stop_avg = monitor_timing.stops ? (monitor_timing.stop_total_us / monitor_timing.stops) : 0;
  uint64_t inject_avg = monitor_timing.injections ? (monitor_timing.inject_total_us / monitor_timing.injections) : 0;

  fprintf(f,
          "{\"mode\":\"%s\",\"stops\":%llu,\"stop_avg_us\":%llu,\"stop_max_us\":%llu,"
          "\"injections\":%llu,\"inject_avg_us\":%llu,\"inject_max_us\":%llu,"
          "\"timeouts\":%llu}\n",
          zn_exec_fd >= 0 ? "kexec" : "ptrace",
          (unsigned long long)monitor_timing.stops,
          (unsigned long long)stop_avg,
          (unsigned long long)monitor_timing.stop_max_us,
          (unsigned long long)monitor_timing.injections,
          (unsigned long long)inject_avg,
          (unsigned long long)monitor_timing.inject_max_us,
          (unsigned long long)monitor_timing.timeouts);
  fclose(f);
  if (rename(MONITOR_DIAG_TMP_PATH, MONITOR_DIAG_PATH) == -1) PLOGE("rename %s", MONITOR_DIAG_PATH);
}

static void record_stop_timing(uint64_t elapsed_us, bool was_injection) {
  bool should_flush = false;
  monitor_timing.stops++;
  monitor_timing.stop_total_us += elapsed_us;
  if (elapsed_us > monitor_timing.stop_max_us) {
    monitor_timing.stop_max_us = elapsed_us;
    should_flush = true;
  }
  if (was_injection) {
    monitor_timing.injections++;
    monitor_timing.inject_total_us += elapsed_us;
    if (elapsed_us > monitor_timing.inject_max_us) {
      monitor_timing.inject_max_us = elapsed_us;
    }
    should_flush = true;
  } else if ((monitor_timing.stops % 16) == 0) {
    should_flush = true;
  }

  if (should_flush) flush_monitor_timing();
}

/* A ptrace request whose failure is worth a log line; ESRCH (target already gone) is expected. */
static bool ptrace_logged(int req, pid_t pid, const char *what, void *data) {
  if (ptrace(req, pid, 0, data) != -1) return true;

  if (errno == ESRCH) LOGD("%s(%d): process already gone", what, (int)pid);
  else PLOGE("%s(%d)", what, (int)pid);

  return false;
}

/* INFO: Tell traced `pid` to stop with SIGSTOP, wait up to `timeout_ms` using
           non-blocking waitpid(__WALL | WNOHANG), and detach with SIGSTOP so the
           handoff tracer can attach. On timeout or unexpected stop, detaches
           cleanly (and resumes if `resume_on_fail`) so a stuck target never
           blocks the init monitor. */
static bool stop_and_detach_for_handoff(int pid, int *status_out, int timeout_ms, bool resume_on_fail) {
  kill(pid, SIGSTOP);
  ptrace_logged(PTRACE_CONT, pid, "PTRACE_CONT", NULL);

  uint64_t deadline = monotonic_us() + (uint64_t)timeout_ms * 1000ULL;
  int st = 0;
  pid_t r = 0;
  int polls = 0;

  while (1) {
    r = waitpid(pid, &st, __WALL | WNOHANG);
    if (r == pid) {
      if (WIFSTOPPED(st) && (st >> 8 == SIGSTOP)) break;
      if (!WIFSTOPPED(st)) break;

      /* Unrelated signal/event before SIGSTOP: forward signal and keep waiting. */
      int sig = (st >> 16) ? 0 : WSTOPSIG(st);
      if (ptrace(PTRACE_CONT, pid, 0, sig) == -1) break;
      continue;
    }
    if (r == -1) {
      if (errno == EINTR) continue;
      break;
    }
    if (monotonic_us() >= deadline) {
      monitor_timing.timeouts++;
      LOGE("monitor: timed out (%d ms) waiting for pid %d to stop; detaching", timeout_ms, pid);
      break;
    }
    long sleep_ns = polls < 4 ? 25000L : (polls < 12 ? 100000L : 500000L);
    polls++;
    struct timespec nap = { .tv_sec = 0, .tv_nsec = sleep_ns };
    nanosleep(&nap, NULL);
  }

  *status_out = st;

  if (r == pid && WIFSTOPPED(st) && (st >> 8 == SIGSTOP)) {
    ptrace_logged(PTRACE_DETACH, pid, "PTRACE_DETACH", (void *)(intptr_t)SIGSTOP);
    *status_out = 0;
    return true;
  }

  ptrace_logged(PTRACE_DETACH, pid, "PTRACE_DETACH", NULL);
  if (resume_on_fail) kill(pid, SIGCONT);
  *status_out = 0;
  return false;
}

static bool update_status(const char *message);


const char *monitor_stop_reason = NULL;

struct environment_information {
  char *root_impl;
  char **modules;
  uint32_t modules_len;
};

static struct environment_information environment_information64;

enum ptracer_tracing_state {
  TRACING,
  STOPPING,
  STOPPED,
  EXITING
};

enum ptracer_tracing_state tracing_state = TRACING;

static struct zygote_limiter limiter64 = { .last_sec = INT64_MIN / 2, .count = 0 };

struct rezygiskd_status {
  bool supported;
  bool zygote_injected;
  bool daemon_running;
  pid_t daemon_pid;
  char *daemon_info;
  char *daemon_error_info;
};

struct rezygiskd_status status64 = {
  .supported = false,
  .zygote_injected = false,
  .daemon_running = false,
  .daemon_pid = -1,
  .daemon_info = NULL,
  .daemon_error_info = NULL
};

int monitor_epoll_fd;
bool monitor_events_running = true;
typedef void (*monitor_event_callback_t)(void);

bool monitor_events_init() {
  monitor_epoll_fd = epoll_create1(EPOLL_CLOEXEC);
  if (monitor_epoll_fd == -1) {
    PLOGE("epoll_create1");

    return false;
  }

  return true;
}

bool monitor_events_register_event(monitor_event_callback_t event_cb, int fd, uint32_t events) {
  struct epoll_event ev = {
    .data.ptr = (void *)event_cb,
    .events = events
  };

  if (epoll_ctl(monitor_epoll_fd, EPOLL_CTL_ADD, fd, &ev) == -1) {
    PLOGE("epoll_ctl");

    return false;
  }

  return true;
}

bool monitor_events_unregister_event(int fd) {
  if (epoll_ctl(monitor_epoll_fd, EPOLL_CTL_DEL, fd, NULL) == -1) {
    PLOGE("epoll_ctl");

    return false;
  }

  return true;
}

void monitor_events_stop() {
  monitor_events_running = false;
}

static void zn_exec_callback(void);

void monitor_events_loop() {
  struct epoll_event events[2];
  while (monitor_events_running) {
    int nfds = epoll_wait(monitor_epoll_fd, events, 2, -1);
    if (nfds == -1 && errno != EINTR) {
      PLOGE("epoll_wait");

      monitor_events_running = false;

      break;
    }

    for (int i = 0; i < nfds; i++) {
      if (events[i].events & (EPOLLERR | EPOLLHUP)) {
        if (events[i].data.ptr == (void *)zn_exec_callback) {
          LOGW("zn_exec epoll hangup/error 0x%x; falling back to ptrace", events[i].events);
          zn_exec_stop();
          if (tracing_state == TRACING && !claim_init_tracer()) {
            LOGE("zn_exec fallback to init ptrace failed");
          }
          continue;
        }
        LOGE("Failed epoll event 0x%x on handler %p", events[i].events, events[i].data.ptr);

        monitor_events_running = false;

        break;
      }

      ((monitor_event_callback_t)events[i].data.ptr)();

      if (!monitor_events_running) break;
    }
  }

  if (monitor_epoll_fd >= 0) close(monitor_epoll_fd);
  monitor_epoll_fd = -1;
}

int monitor_sock_fd;

bool rezygiskd_listener_init() {
  monitor_sock_fd = socket(PF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (monitor_sock_fd == -1) {
    PLOGE("socket create");

    return false;
  }

  struct sockaddr_un addr = {
    .sun_family = AF_UNIX,
    .sun_path = { 0 }
  };

  int n = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s/%s", rezygiskd_get_path(), SOCKET_NAME);
  if (n <= 0 || (size_t)n >= sizeof(addr.sun_path)) {
    LOGE("monitor socket path too long");
    close(monitor_sock_fd);
    monitor_sock_fd = -1;

    return false;
  }

  unlink(addr.sun_path);

  socklen_t socklen = sizeof(sa_family_t) + (socklen_t)n;
  mode_t old_umask = umask(0177); /* Q15: socket is created 0600, no chmod race */
  int bind_rc = bind(monitor_sock_fd, (struct sockaddr *)&addr, socklen);
  umask(old_umask);
  if (bind_rc == -1) {
    PLOGE("bind socket");
    close(monitor_sock_fd);
    monitor_sock_fd = -1;

    return false;
  }

  int on = 1;
  if (setsockopt(monitor_sock_fd, SOL_SOCKET, SO_PASSCRED, &on, sizeof(on)) == -1) {
    PLOGE("SO_PASSCRED");
    close(monitor_sock_fd);
    monitor_sock_fd = -1;

    return false;
  }

  return true;
}

static bool pkt_read_u32(const uint8_t *pkt, size_t len, size_t *off, uint32_t *out) {
  if (*off + sizeof(uint32_t) > len) return false;
  memcpy(out, pkt + *off, sizeof(uint32_t));
  *off += sizeof(uint32_t);
  return true;
}

static char *pkt_read_str(const uint8_t *pkt, size_t len, size_t *off, uint32_t str_len) {
  if (str_len > 4096 || *off + str_len > len) return NULL;
  char *s = malloc((size_t)str_len + 1);
  if (!s) return NULL;
  memcpy(s, pkt + *off, str_len);
  s[str_len] = '\0';
  *off += str_len;
  return s;
}

static void ctl_start(void) {
  /* RULE-002/031: a deliberate start forgets earlier zygote starts and the old stop reason. */
  zygote_limiter_reset(&limiter64);
  struct monitor_step step = monitor_ctl_start((enum monitor_state)tracing_state, zn_exec_fd >= 0);
  enum ptracer_tracing_state next = (enum ptracer_tracing_state)step.next;

  if (step.action == MA_SYNC_TARGETS) {
    zn_exec_sync_targets();
  } else if (step.action == MA_SEIZE_INIT) {
    LOGI("Start tracing init");

    if (ptrace(PTRACE_SEIZE, 1, 0, PTRACE_O_TRACEFORK) == -1) {
      PLOGE("seize init on start");
      next = STOPPED;
      monitor_stop_reason = "cannot trace init";
      step.clear_reason = false;
    }
  } else if (tracing_state == STOPPING) {
    LOGI("Continue tracing init");
  }

  if (step.clear_reason) monitor_stop_reason = NULL;
  tracing_state = next;

  update_status(NULL);
}

static void ctl_stop() {
  struct monitor_step step = monitor_ctl_stop((enum monitor_state)tracing_state, zn_exec_fd >= 0);

  if (step.set_user_reason) {
    LOGI("Stop tracing requested");

    monitor_stop_reason = "user requested";
    tracing_state = (enum ptracer_tracing_state)step.next;
    if (step.action == MA_INTERRUPT_INIT) ptrace_logged(PTRACE_INTERRUPT, 1, "PTRACE_INTERRUPT", NULL);
    update_status(NULL);
  }
}

static void ctl_exit() {
  LOGI("Prepare for exit ...");

  tracing_state = EXITING;
  monitor_stop_reason = "user requested";

  update_status(NULL);
  monitor_events_stop();
}

static void ctl_reload() {
  if (zn_exec_fd >= 0) {
    zn_exec_sync_targets();
    LOGI("zn_exec: reloaded target rules");
  }
}

static void ctl_release_kexec() {
  if (zn_exec_fd < 0) {
    flush_monitor_timing();

    return;
  }

  LOGI("zn_exec: releasing kernel exec trigger");
  monitor_events_unregister_event(zn_exec_fd);
  zn_exec_stop();

  if (tracing_state == TRACING && !claim_init_tracer()) {
    LOGW("zn_exec: cannot trace init, re-acquiring kernel exec trigger");
    if (!zn_exec_init()) {
      tracing_state = STOPPED;
      monitor_stop_reason = "kernel exec trigger released";
    }
  }

  update_status(NULL);
  flush_monitor_timing();
}

static void ctl_acquire_kexec() {
  if (zn_exec_fd >= 0) return;

  if (tracing_state == TRACING) {
    LOGI("zn_exec: detaching init before re-acquiring kernel exec trigger");
    kexec_acquire_pending = true;
    tracing_state = STOPPING;
    ptrace_logged(PTRACE_INTERRUPT, 1, "PTRACE_INTERRUPT", NULL);
  } else if (tracing_state == STOPPED) {
    if (zn_exec_init()) tracing_state = STOPPED;
    update_status(NULL);
  } else {
    kexec_acquire_pending = true;
  }
}

static void on_zygote64_injected() {
  LOGI("Received Zygote64 injected command");
  status64.zygote_injected = true;
  update_status(NULL);
}

static void on_daemon64_set_info(const uint8_t *pkt, size_t pkt_len, size_t off) {
  LOGD("Received ReZygiskd64 info");

  uint32_t root_impl_len = 0;
  if (!pkt_read_u32(pkt, pkt_len, &off, &root_impl_len)) {
    LOGE("read ReZygiskd64 root impl len");

    return;
  }

  char *new_root_impl = pkt_read_str(pkt, pkt_len, &off, root_impl_len);
  if (new_root_impl == NULL) {
    LOGE("read ReZygiskd64 root impl");

    return;
  }

  uint32_t new_modules_len = 0;
  if (!pkt_read_u32(pkt, pkt_len, &off, &new_modules_len) || new_modules_len > 1024) {
    LOGE("read ReZygiskd64 modules len");
    free(new_root_impl);

    return;
  }

  char **new_modules = new_modules_len ? calloc(new_modules_len, sizeof(char *)) : NULL;
  if (new_modules_len && new_modules == NULL) {
    PLOGE("calloc ReZygiskd64 modules");
    free(new_root_impl);

    return;
  }

  bool mods_ok = true;
  for (size_t i = 0; i < new_modules_len; i++) {
    uint32_t module_name_len = 0;
    if (!pkt_read_u32(pkt, pkt_len, &off, &module_name_len) ||
        (new_modules[i] = pkt_read_str(pkt, pkt_len, &off, module_name_len)) == NULL) {
      LOGE("read ReZygiskd64 module %zu", i);
      for (size_t j = 0; j < i; j++) free(new_modules[j]);
      free(new_modules);
      free(new_root_impl);
      mods_ok = false;
      break;
    }
    LOGD("ReZygiskd64 module %zu: %s", i, new_modules[i]);
  }
  if (!mods_ok) return;

  free((void *)environment_information64.root_impl);
  environment_information64.root_impl = new_root_impl;
  LOGD("ReZygiskd64 root impl: %s", environment_information64.root_impl);

  if (environment_information64.modules) {
    for (size_t i = 0; i < environment_information64.modules_len; i++) {
      free((void *)environment_information64.modules[i]);
    }
    free((void *)environment_information64.modules);
  }
  environment_information64.modules = new_modules;
  environment_information64.modules_len = new_modules_len;

  update_status(NULL);
}

static void on_daemon64_set_error_info(const uint8_t *pkt, size_t pkt_len, size_t off) {
  LOGD("Received ReZygiskd64 error info");

  uint32_t error_info_len = 0;
  if (!pkt_read_u32(pkt, pkt_len, &off, &error_info_len)) {
    LOGE("read ReZygiskd64 error info len");

    return;
  }

  char *new_err = pkt_read_str(pkt, pkt_len, &off, error_info_len);
  if (new_err == NULL) {
    LOGE("read ReZygiskd64 error info");

    return;
  }

  free(status64.daemon_error_info);
  status64.daemon_error_info = new_err;
  LOGD("ReZygiskd64 error info: %s", status64.daemon_error_info);

  update_status(NULL);
}

void rezygiskd_listener_callback() {
  while (1) {
    uint8_t pkt[4096];
    struct iovec iov = { .iov_base = pkt, .iov_len = sizeof(pkt) };
    union {
      char buf[CMSG_SPACE(sizeof(struct ucred))];
      struct cmsghdr align;
    } ctrl;
    struct msghdr mh = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = ctrl.buf, .msg_controllen = sizeof(ctrl.buf) };
    ssize_t nread = TEMP_FAILURE_RETRY(recvmsg(monitor_sock_fd, &mh, 0));
    if (nread == -1) {
      if (errno == EINTR || errno == EWOULDBLOCK) break;

      PLOGE("recv socket");

      break;
    }
    if (nread < 1) continue;

    bool have_cred = false;
    uid_t sender_uid = (uid_t)-1;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&mh); c; c = CMSG_NXTHDR(&mh, c)) {
      if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_CREDENTIALS &&
          c->cmsg_len >= CMSG_LEN(sizeof(struct ucred))) {
        struct ucred cr;
        memcpy(&cr, CMSG_DATA(c), sizeof(cr));
        have_cred = true;
        sender_uid = cr.uid;
      }
    }
    if (!monitor_sender_ok(have_cred, sender_uid)) {
      LOGW("monitor: dropped command %u from uid %d (%s)", (unsigned)pkt[0], have_cred ? (int)sender_uid : -1,
           have_cred ? "not root" : "no credentials");

      continue;
    }

    uint8_t cmd = pkt[0];
    size_t pkt_len = (size_t)nread;
    size_t off = 1;

    switch (cmd) {
      case START: ctl_start(); break;
      case STOP: ctl_stop(); break;
      case EXIT: ctl_exit(); break;
      case RELOAD: ctl_reload(); break;
      case RELEASE_KEXEC: ctl_release_kexec(); break;
      case ACQUIRE_KEXEC: ctl_acquire_kexec(); break;
      case ZYGOTE64_INJECTED: on_zygote64_injected(); break;
      case DAEMON64_SET_INFO: on_daemon64_set_info(pkt, pkt_len, off); break;
      case DAEMON64_SET_ERROR_INFO: on_daemon64_set_error_info(pkt, pkt_len, off); break;
    }
  }
}

void rezygiskd_listener_stop() {
  if (monitor_sock_fd >= 0) close(monitor_sock_fd);
  monitor_sock_fd = -1;
}

#define MAX_RETRY_COUNT 4

static struct zygote_launch launch64 = { false };
static struct daemon_respawn respawn64 = { .count = 0 };
static bool daemon_respawn_exhausted = false;

static int64_t monotonic_sec(void) {
  struct timespec now = { 0 };
  clock_gettime(CLOCK_MONOTONIC, &now);

  return (int64_t)now.tv_sec;
}

static unsigned long read_pid_starttime(pid_t pid);
static pid_t last_zygote64_pid = 0;
static unsigned long last_zygote64_start = 0;

static bool should_stop_inject64(pid_t pid) {
  unsigned long st = read_pid_starttime(pid);
  if (last_zygote64_pid == 0) {
    last_zygote64_pid = pid;
    last_zygote64_start = st;
    return false;
  }
  if (kill(last_zygote64_pid, 0) == 0 &&
      (last_zygote64_start == 0 || read_pid_starttime(last_zygote64_pid) == last_zygote64_start)) {
    /* Previous zygote64 is still alive (same starttime); this exec is not a restart. */
    return false;
  }
  last_zygote64_pid = pid;
  last_zygote64_start = st;
  return zygote_limiter_hit(&limiter64, monotonic_sec());
}

/* Why injection stopped when the daemon is unavailable. */
static const char *daemon_stop_reason(void) {
  return daemon_respawn_exhausted ? "ReZygiskd keeps crashing" : "ReZygiskd not running";
}

static bool ensure_daemon_created(void) {
  if (status64.daemon_pid != -1) {
    if (status64.daemon_running) {
      LOGI("ReZygiskd64 already running");

      return true;
    }

    /* RULE-034: the daemon died. Respawn it, but not endlessly. */
    if (!daemon_respawn_allowed(&respawn64, monotonic_sec())) {
      if (!daemon_respawn_exhausted) LOGW("ReZygiskd64 died too often, not respawning");
      daemon_respawn_exhausted = true;

      return false;
    }

    LOGW("respawning ReZygiskd64 (previous pid %d)", (int)status64.daemon_pid);
  }

  pid_t pid = fork();
  if (pid < 0) {
    PLOGE("create ReZygiskd64");

    return false;
  }

  if (pid == 0) {
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGCHLD);
    sigprocmask(SIG_UNBLOCK, &mask, NULL);

    const char *daemon_name = "./bin/zygiskd64";
    execl(daemon_name, daemon_name, NULL);

    PLOGE("exec ReZygiskd64 failed");

    exit(1);
  }

  status64.supported = true;
  status64.daemon_pid = pid;
  status64.daemon_running = true;
  free(status64.daemon_error_info);
  status64.daemon_error_info = NULL;
  daemon_respawn_exhausted = false;

  return true;
}

#define APP_PROCESS_64 "/system/bin/app_process64"

#define SIGCHLD_MAX_PROCS 256

int sigchld_signal_fd;
struct signalfd_siginfo sigchld_fdsi;
int sigchld_status;

static pid_t sigchld_process[SIGCHLD_MAX_PROCS];
static unsigned long sigchld_start[SIGCHLD_MAX_PROCS];

/* /proc/<pid>/stat field 22 (starttime) distinguishes a reused pid from the traced process. */
static unsigned long read_pid_starttime(pid_t pid) {
  char path[64];
  snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
  FILE *f = fopen(path, "re");
  if (!f) return 0;

  char buf[512];
  if (!fgets(buf, sizeof(buf), f)) {
    fclose(f);
    return 0;
  }
  fclose(f);

  char *rp = strrchr(buf, ')');
  if (!rp || !rp[1]) return 0;
  char *p = rp + 2;
  for (int field = 3; field < 22; field++) {
    p = strchr(p, ' ');
    if (!p) return 0;
    p++;
  }
  return strtoul(p, NULL, 10);
}

static bool track_traced_pid(pid_t pid) {
  unsigned long start = read_pid_starttime(pid);
  for (size_t i = 0; i < SIGCHLD_MAX_PROCS; i++) {
    if (sigchld_process[i] == 0) {
      sigchld_process[i] = pid;
      sigchld_start[i] = start;
      return true;
    }
  }
  /* Table full: prune dead or pid-reused slots before giving up. */
  for (size_t i = 0; i < SIGCHLD_MAX_PROCS; i++) {
    if (sigchld_process[i] <= 0) continue;
    unsigned long old = read_pid_starttime(sigchld_process[i]);
    if (old == 0 || (sigchld_start[i] && old != sigchld_start[i]) ||
        (kill(sigchld_process[i], 0) == -1 && errno == ESRCH)) {
      sigchld_process[i] = pid;
      sigchld_start[i] = start;
      return true;
    }
  }
  LOGW("sigchld_process table full (%d); detaching pid %d", SIGCHLD_MAX_PROCS, pid);
  return false;
}

static bool is_tracked_pid(pid_t pid) {
  unsigned long start = read_pid_starttime(pid);
  for (size_t i = 0; i < SIGCHLD_MAX_PROCS; i++) {
    if (sigchld_process[i] != pid) continue;
    if (start && sigchld_start[i] && start != sigchld_start[i]) {
      sigchld_process[i] = 0;
      sigchld_start[i] = 0;
      return false;
    }
    return true;
  }
  return false;
}

static void untrack_traced_pid(pid_t pid) {
  for (size_t i = 0; i < SIGCHLD_MAX_PROCS; i++) {
    if (sigchld_process[i] == pid) {
      sigchld_process[i] = 0;
      sigchld_start[i] = 0;
      return;
    }
  }
}

static bool claim_init_tracer() {
  if (ptrace(PTRACE_SEIZE, 1, 0, PTRACE_O_TRACEFORK) == -1) {
    /* INFO: In cases where, for example, 2 ReZygisks were executed, the second
               process won't be able to seize init due to limitations of ptrace.
               In this case, we should just exit the second process to avoid
               conflicts. */
    if (errno == EPERM) {
      LOGW("Another process is already tracing init");

      update_status("❌ Multiple Zygisks functioning");
    } else {
      PLOGE("failed to seize init");
    }

    return false;
  }

  return true;
}

bool sigchld_listener_init() {
  memset(sigchld_process, 0, sizeof(sigchld_process));
  memset(sigchld_start, 0, sizeof(sigchld_start));

  sigset_t mask;
  sigemptyset(&mask);
  sigaddset(&mask, SIGCHLD);

  if (sigprocmask(SIG_BLOCK, &mask, NULL) == -1) {
    PLOGE("set sigprocmask");

    return false;
  }

  sigchld_signal_fd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
  if (sigchld_signal_fd == -1) {
    PLOGE("create signalfd");

    return false;
  }

  return true;
}

/* One wait status for init (pid 1). Always fully handled here. */
static void handle_init_event(int pid) {
  if (STOPPED_WITH(SIGTRAP, PTRACE_EVENT_FORK)) {
    long child_pid;

    ptrace(PTRACE_GETEVENTMSG, pid, 0, &child_pid);

    LOGV("forked %ld", child_pid);
  } else if (STOPPED_WITH(SIGTRAP, PTRACE_EVENT_STOP) && tracing_state == STOPPING) {
    if (ptrace(PTRACE_DETACH, 1, 0, 0) == -1) PLOGE("failed to detach init");

    tracing_state = STOPPED;

    LOGI("stop tracing init");

    if (kexec_acquire_pending) {
      kexec_acquire_pending = false;
      if (!zn_exec_init() && claim_init_tracer()) tracing_state = TRACING;
      update_status(NULL);
    }

    return;
  }

  if (WIFSTOPPED(sigchld_status)) {
    if (WPTEVENT(sigchld_status) == 0) {
      if (WSTOPSIG(sigchld_status) != SIGSTOP && WSTOPSIG(sigchld_status) != SIGTSTP && WSTOPSIG(sigchld_status) != SIGTTIN && WSTOPSIG(sigchld_status) != SIGTTOU) {
        LOGW("inject signal sent to init: %s %d", sigabbrev_np(WSTOPSIG(sigchld_status)), WSTOPSIG(sigchld_status));

        ptrace(PTRACE_CONT, pid, 0, WSTOPSIG(sigchld_status));

        return;
      } else {
        LOGW("suppress stopping signal sent to init: %s %d", sigabbrev_np(WSTOPSIG(sigchld_status)), WSTOPSIG(sigchld_status));
      }
    }

    ptrace(PTRACE_CONT, pid, 0, 0);
  }
}

static void handle_daemon_exit(int pid) {
  char status_str[64];
  parse_status(sigchld_status, status_str, sizeof(status_str));

  LOGW("daemon64 pid %d exited: %s", pid, status_str);
  status64.daemon_running = false;

  if (!status64.daemon_error_info) {
    status64.daemon_error_info = strdup(status_str);
    if (!status64.daemon_error_info) {
      LOGE("malloc daemon64 error info failed");
    }
  }

  update_status(NULL);

  /* RULE-034: bring the daemon back now rather than at the next zygote start, so Zygisk is
     not left without one in between. daemon_respawn_allowed() bounds this to 3 in 60 s. */
  if (tracing_state == TRACING && ensure_daemon_created()) update_status(NULL);
}

/* A process we did not know yet reported a stop: start tracking it for its exec. */
static void handle_new_process(int pid) {
  if (!WIFSTOPPED(sigchld_status)) return;

  LOGV("new process %d attached", pid);

  if (!track_traced_pid(pid)) {
    ptrace(PTRACE_DETACH, pid, 0, 0);
    return;
  }

  ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACEEXEC);
  ptrace(PTRACE_CONT, pid, 0, 0);
}

/* Native Zygisk Next target: stop it before the linker runs user code, detach in group-stop,
   then hand it to our own trace-zn injector. Returns whether the process was handed off. */
static bool inject_zn_target(int pid, const char *program) {
  (void)ensure_daemon_created();

  const char *zn_tracer = zn_tracer_for_program(program);
  if (zn_tracer == NULL) {
    LOGW("zn: %s is a 32-bit target, not supported; leaving it alone", program);

    ptrace(PTRACE_DETACH, pid, 0, 0);
    sigchld_status = 0;

    return false;
  }

  LOGI("zn: native target pid=%d program=%s tracer=%s", pid, program, zn_tracer);

  if (!stop_and_detach_for_handoff(pid, &sigchld_status, HANDOFF_STOP_TIMEOUT_MS, true)) {
    LOGE("zn: failed to stop %d (%s) for injection", pid, program);

    return false;
  }

  int zp = fork_dont_care();
  if (zp == 0) {
    char pid_str[32];
    snprintf(pid_str, sizeof(pid_str), "%d", pid);

    execl(zn_tracer, basename((char *)zn_tracer), "trace-zn", pid_str, program, NULL);

    PLOGE("zn: failed to exec trace-zn");

    /* INFO: Never kill a ZN target; resume it instead. */
    kill(pid, SIGCONT);
    exit(1);
  } else if (zp == -1) {
    PLOGE("zn: failed to fork for trace-zn, resuming %d", pid);

    kill(pid, SIGCONT);
  }

  return true;
}

/* Zygote exec: stop it and let `tracer` inject. Returns whether the zygote was handed off. */
static bool handoff_to_tracer(int pid, const char *tracer) {
  LOGI("handoff tracer: pid=%d program=%s tracer=%s", pid, APP_PROCESS_64, tracer);

  LOGD("stopping %d", pid);
  if (!stop_and_detach_for_handoff(pid, &sigchld_status, HANDOFF_STOP_TIMEOUT_MS, true)) {
    LOGW("handoff: pid %d did not stop as expected", pid);

    return false;
  }
  LOGD("detached %d", pid);

  bool is_restart = zygote_launch_is_restart(&launch64);
  sigchld_status = 0;
  int p = fork_dont_care();

  /* RULE-033: only a launch that really forked counts as "started once". */
  if (p > 0) zygote_launch_committed(&launch64);

  if (p == 0) {
    char pid_str[32];
    snprintf(pid_str, sizeof(pid_str), "%d", pid);

    LOGI("exec tracer command: %s trace %s%s", tracer, pid_str, is_restart ? " --restart" : "");

    /* INFO: Only restart companions if it's not the first time */
    if (is_restart) {
      execl(tracer, basename((char *)tracer), "trace", pid_str, "--restart", NULL);
    } else {
      execl(tracer, basename((char *)tracer), "trace", pid_str, NULL);
    }

    PLOGE("failed to exec, kill");

    kill(pid, SIGKILL);
    exit(1);
  } else if (p == -1) {
    PLOGE("failed to fork, kill");

    kill(pid, SIGKILL);
  }

  return true;
}

/* Gate for a 64-bit zygote exec: false (with tracing stopped) when it restarts too often or the
   daemon cannot be brought up. */
static bool zygote64_may_inject(pid_t pid) {
  if (should_stop_inject64(pid)) {
    LOGW("Zygote64 restart too much times, stop injecting");

    tracing_state = STOPPING;
    monitor_stop_reason = "Zygote crashed";
    ptrace_logged(PTRACE_INTERRUPT, 1, "PTRACE_INTERRUPT", NULL);

    return false;
  }

  if (!ensure_daemon_created()) {
    LOGW("ReZygiskd 64-bit not running, stop injecting");

    tracing_state = STOPPING;
    monitor_stop_reason = daemon_stop_reason();
    ptrace_logged(PTRACE_INTERRUPT, 1, "PTRACE_INTERRUPT", NULL);

    return false;
  }

  return true;
}

/* Returns false when the process was already untracked and detached here (no common tail). */
static bool handle_exec_event(int pid) {
  uint64_t exec_t0 = monotonic_us();
  bool did_inject = false;
  char program[PATH_MAX];
  if (get_program(pid, program, sizeof(program)) == -1) {
    LOGW("failed to get program %d", pid);

    untrack_traced_pid(pid);
    ptrace(PTRACE_DETACH, pid, 0, 0);
    record_stop_timing(monotonic_us() - exec_t0, false);

    return false;
  }

  LOGV("%d program %s", pid, program);

  if (tracing_state != TRACING) {
    LOGW("stop injecting %d because not tracing", pid);
  } else if (strcmp(program, APP_PROCESS_64) == 0) {
    if (zygote64_may_inject(pid)) did_inject = handoff_to_tracer(pid, "./bin/zygisk-ptrace64");
  } else if (zn_has_target(program)) {
    did_inject = inject_zn_target(pid, program);
  }

  record_stop_timing(monotonic_us() - exec_t0, did_inject);

  return true;
}

void sigchld_listener_callback() {
  while (1) {
    ssize_t s = read(sigchld_signal_fd, &sigchld_fdsi, sizeof(sigchld_fdsi));
    if (s == -1) {
      if (errno == EAGAIN) break;

      PLOGE("read signalfd");

      continue;
    }

    if (s != sizeof(sigchld_fdsi)) {
      LOGW("read %zu != %zu", s, sizeof(sigchld_fdsi));

      continue;
    }

    if (sigchld_fdsi.ssi_signo != SIGCHLD) {
      LOGW("no sigchld received");

      continue;
    }

    int pid;
    while ((pid = waitpid(-1, &sigchld_status, __WALL | WNOHANG)) != 0) {
      if (pid == -1) {
        if (errno == EINTR) continue;
        if (errno != ECHILD) PLOGE("waitpid");
        break;
      }

      if (pid == 1) {
        handle_init_event(pid);

        continue;
      }

      if (status64.supported && pid == status64.daemon_pid) {
        handle_daemon_exit(pid);

        continue;
      }

      if (!is_tracked_pid(pid)) {
        handle_new_process(pid);

        continue;
      }

      if (STOPPED_WITH(SIGTRAP, PTRACE_EVENT_EXEC)) {
        if (!handle_exec_event(pid)) continue;
      } else {
        char status_str[64];
        parse_status(sigchld_status, status_str, sizeof(status_str));

        LOGW("process %d received unknown sigchld_status %s", pid, status_str);
      }

      untrack_traced_pid(pid);

      if (WIFSTOPPED(sigchld_status)) {
        LOGV("detach process %d", pid);

        ptrace(PTRACE_DETACH, pid, 0, 0);
      }
    }
  }
}

void sigchld_listener_stop() {
  if (sigchld_signal_fd >= 0) close(sigchld_signal_fd);
  sigchld_signal_fd = -1;

  memset(sigchld_process, 0, sizeof(sigchld_process));
  memset(sigchld_start, 0, sizeof(sigchld_start));
}

static char pre_section[1024];
static char post_section[1024];

static void append_str(char *dst, size_t dst_size, const char *src) {
  size_t len = strlen(dst);
  if (len + 1 >= dst_size) return;
  snprintf(dst + len, dst_size - len, "%s", src);
}

static void fprint_json_str(FILE *f, const char *s) {
  fputc('"', f);
  if (s) {
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
      if (*p == '"' || *p == '\\') {
        fputc('\\', f);
        fputc(*p, f);
      } else if (*p >= 0x20) {
        fputc(*p, f);
      }
    }
  }
  fputc('"', f);
}

#define WRITE_STATUS_ABI(suffix)                                                     \
  if (status ## suffix.supported) {                                                  \
    append_str(status_text, sizeof(status_text), ", ReZygisk " # suffix "-bit: ");   \
                                                                                     \
    if (tracing_state != TRACING) append_str(status_text, sizeof(status_text), "❌");\
    else if (status ## suffix.zygote_injected && status ## suffix.daemon_running)    \
      append_str(status_text, sizeof(status_text), "✅");                            \
    else append_str(status_text, sizeof(status_text), "⚠️");                         \
                                                                                     \
    if (!status ## suffix.daemon_running) {                                          \
      if (status ## suffix.daemon_error_info) {                                      \
        append_str(status_text, sizeof(status_text), "(ReZygiskd: ");                \
        append_str(status_text, sizeof(status_text), status ## suffix.daemon_error_info); \
        append_str(status_text, sizeof(status_text), ")");                           \
      } else {                                                                       \
        append_str(status_text, sizeof(status_text), "(ReZygiskd: not running)");    \
      }                                                                              \
    }                                                                                \
  }

static bool update_status(const char *message) {
  FILE *prop = fopen(ZN_MODULE_DIR "/module.prop.tmp", "w");
  if (prop == NULL) {
    PLOGE("failed to open prop.tmp");

    return false;
  }

  if (message) {
    char clean[256];
    snprintf(clean, sizeof(clean), "%s", message);
    fprintf(prop, "%s[%s] %s", pre_section, sanitize_prop_text(clean), post_section);
    fclose(prop);
    if (rename(ZN_MODULE_DIR "/module.prop.tmp", ZN_MODULE_DIR "/module.prop") == -1)
      PLOGE("rename module.prop");

    return true;
  }

  char status_text[256] = "Monitor: ";
  switch (tracing_state) {
    case TRACING: {
      append_str(status_text, sizeof(status_text), "✅");

      break;
    }
    case STOPPING: [[fallthrough]];
    case STOPPED: {
      append_str(status_text, sizeof(status_text), "⛔");

      break;
    }
    case EXITING: {
      append_str(status_text, sizeof(status_text), "❌");

      break;
    }
  }

  WRITE_STATUS_ABI(64)

  fprintf(prop, "%s[%s] %s", pre_section, sanitize_prop_text(status_text), post_section);
  fclose(prop);
  if (rename(ZN_MODULE_DIR "/module.prop.tmp", ZN_MODULE_DIR "/module.prop") == -1)
    PLOGE("rename module.prop");

  if (environment_information64.root_impl) {
    FILE *json = fopen(ZN_STATE_DIR "/state.json.tmp", "w");
    if (json == NULL) {
      PLOGE("failed to open state.json.tmp");

      return false;
    }

    fprintf(json, "{\n  \"root\": ");
    fprint_json_str(json, environment_information64.root_impl);
    fprintf(json, ",\n");

    fprintf(json, "  \"monitor\": {\n");
    fprintf(json, "    \"state\": \"%d\"", tracing_state);
    if (monitor_stop_reason) {
      fprintf(json, ",\n    \"reason\": ");
      fprint_json_str(json, monitor_stop_reason);
      fprintf(json, "\n");
    } else {
      fprintf(json, "\n");
    }

    if (status64.supported) {
      fprintf(json, "  },\n");
      fprintf(json, "  \"rezygiskd\": {\n");
      fprintf(json, "    \"64\": {\n");
      fprintf(json, "      \"state\": %d,\n", status64.daemon_running);
      if (status64.daemon_error_info) {
        fprintf(json, "      \"reason\": ");
        fprint_json_str(json, status64.daemon_error_info);
        fprintf(json, ",\n");
      }
      fprintf(json, "      \"modules\": [");

      if (environment_information64.modules) for (uint32_t i = 0; i < environment_information64.modules_len; i++) {
        if (i > 0) fprintf(json, ", ");
        fprint_json_str(json, environment_information64.modules[i]);
      }

      fprintf(json, "]\n");
      fprintf(json, "    }\n");
      fprintf(json, "  },\n");

      fprintf(json, "  \"zygote\": {\n");
      fprintf(json, "    \"64\": %d\n", status64.zygote_injected);
      fprintf(json, "  }\n");
    } else {
      fprintf(json, "  }\n");
    }

    fprintf(json, "}\n");

    fclose(json);
    if (rename(ZN_STATE_DIR "/state.json.tmp", ZN_STATE_DIR "/state.json") == -1)
      PLOGE("rename state.json");
  } else {
    if (remove(ZN_STATE_DIR "/state.json") == -1 && errno != ENOENT) {
      PLOGE("failed to remove state.json");
    }
  }

  LOGI("status updated: %s", status_text);

  return true;
}

#define ZN_EXEC_DEV      "/dev/zn_exec"
#define ZN_EXEC_PATH_MAX 256

struct zn_exec_event {
  int32_t pid;
  char path[ZN_EXEC_PATH_MAX];
};

struct sync_ctx {
  char buf[8192];
  size_t off;
  size_t dropped;
};

static bool sync_cb(const char *id, const char *module_dir, const struct zn_rule *rule, void *vctx) {
  (void)id;
  (void)module_dir;
  struct sync_ctx *c = vctx;

  if (strlen(rule->value) >= ZN_EXEC_PATH_MAX) {
    c->dropped++;

    return true;
  }

  int n = snprintf(c->buf + c->off, sizeof(c->buf) - c->off, "%c:%s\n", rule->by_name ? 'N' : 'P', rule->value);
  if (n > 0 && (size_t)n < sizeof(c->buf) - c->off) c->off += (size_t)n;
  else c->dropped++;

  return true;
}

static void zn_exec_sync_targets(void) {
  if (zn_exec_fd < 0) return;

  struct sync_ctx ctx = { .off = 0, .dropped = 0 };

  /* RULE-021: one scan implementation; rules that do not fit the kernel buffer are reported. */
  zn_scan_rules(zn_modules_dir(), sync_cb, &ctx);
  if (ctx.dropped) LOGW("zn_exec: %zu target rule(s) did not fit and were not synced", ctx.dropped);

  ssize_t wr = write(zn_exec_fd, ctx.buf, ctx.off);
  if (wr < 0) PLOGE("zn_exec: failed syncing target rules");
}

static bool wait_until_stopped(pid_t pid, int timeout_ms) {
  uint64_t deadline = monotonic_us() + (uint64_t)timeout_ms * 1000ULL;
  char stat_path[64];
  snprintf(stat_path, sizeof(stat_path), "/proc/%d/stat", (int)pid);
  int polls = 0;

  while (1) {
    int fd = open(stat_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[512];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return false;
    buf[n] = '\0';

    char *rp = strrchr(buf, ')');
    if (rp && rp[1] == ' ') {
      char st = rp[2];
      if (st == 'T' || st == 't') return true;
      if (st == 'Z' || st == 'X') return false;
    }

    if (monotonic_us() >= deadline) return false;
    long sleep_ns = polls < 4 ? 25000L : (polls < 12 ? 100000L : 500000L);
    polls++;
    struct timespec nap = { .tv_sec = 0, .tv_nsec = sleep_ns };
    nanosleep(&nap, NULL);
  }
}

static bool ensure_daemon_created(void);
static bool should_stop_inject64(pid_t pid);

static void zn_exec_callback(void) {
  struct zn_exec_event ev;

  while (1) {
    ssize_t n = read(zn_exec_fd, &ev, sizeof(ev));
    if (n == -1) {
      if (errno == EINTR) continue;
      if (errno == EAGAIN) break;
      PLOGE("zn_exec: read failed");
      break;
    }
    if (n < (ssize_t)sizeof(ev)) break;

    ev.path[ZN_EXEC_PATH_MAX - 1] = '\0';
    pid_t pid = (pid_t)ev.pid;
    uint64_t exec_t0 = monotonic_us();

    if (tracing_state != TRACING) {
      kill(pid, SIGCONT);
      continue;
    }

    if (!wait_until_stopped(pid, 500)) {
      monitor_timing.timeouts++;
      LOGW("zn_exec: pid %d (%s) did not enter stop state; resuming", (int)pid, ev.path);
      kill(pid, SIGCONT);
      continue;
    }

    bool did_inject = false;

    if (strcmp(ev.path, APP_PROCESS_64) == 0) {
      if (should_stop_inject64(pid)) {
        LOGW("zn_exec: Zygote64 restarted too many times, stopping");
        tracing_state = STOPPED;
        monitor_stop_reason = "Zygote crashed";
        update_status(NULL);
        kill(pid, SIGCONT);
      } else if (!ensure_daemon_created()) {
        LOGW("zn_exec: ReZygiskd64 not running, stopping");
        tracing_state = STOPPED;
        monitor_stop_reason = daemon_stop_reason();
        update_status(NULL);
        kill(pid, SIGCONT);
      } else {
        bool is_restart = zygote_launch_is_restart(&launch64);
        did_inject = true;
        int p = fork_dont_care();
        if (p > 0) zygote_launch_committed(&launch64);
        if (p == 0) {
          char pid_str[32];
          snprintf(pid_str, sizeof(pid_str), "%d", (int)pid);
          LOGI("zn_exec: exec tracer trace %s%s", pid_str, is_restart ? " --restart" : "");
          if (is_restart)
            execl("./bin/zygisk-ptrace64", "zygisk-ptrace64", "trace", pid_str, "--restart", NULL);
          else
            execl("./bin/zygisk-ptrace64", "zygisk-ptrace64", "trace", pid_str, NULL);
          PLOGE("zn_exec: failed to exec trace");
          kill(pid, SIGKILL);
          exit(1);
        } else if (p == -1) {
          PLOGE("zn_exec: failed to fork for trace");
          kill(pid, SIGKILL);
        }
      }
    } else if (zn_has_target(ev.path)) {
      const char *zn_tracer = zn_tracer_for_program(ev.path);
      if (zn_tracer == NULL) {
        kill(pid, SIGCONT);
      } else {
        (void)ensure_daemon_created();
        did_inject = true;
        LOGI("zn_exec: native target pid=%d program=%s", (int)pid, ev.path);
        int zp = fork_dont_care();
        if (zp == 0) {
          char pid_str[32];
          snprintf(pid_str, sizeof(pid_str), "%d", (int)pid);
          execl(zn_tracer, basename((char *)zn_tracer), "trace-zn", pid_str, ev.path, NULL);
          PLOGE("zn_exec: failed to exec trace-zn");
          kill(pid, SIGCONT);
          exit(1);
        } else if (zp == -1) {
          PLOGE("zn_exec: failed to fork for trace-zn, resuming %d", (int)pid);
          kill(pid, SIGCONT);
        }
      }
    } else {
      kill(pid, SIGCONT);
    }

    record_stop_timing(monotonic_us() - exec_t0, did_inject);
  }
}

static bool zn_exec_init(void) {
  zn_exec_fd = open(ZN_EXEC_DEV, O_RDWR | O_CLOEXEC | O_NONBLOCK);
  if (zn_exec_fd < 0) return false;

  zn_exec_sync_targets();
  if (!monitor_events_register_event(zn_exec_callback, zn_exec_fd, EPOLLIN | EPOLLET)) {
    close(zn_exec_fd);
    zn_exec_fd = -1;
    return false;
  }

  tracing_state = TRACING;
  (void)ensure_daemon_created();
  update_status(NULL);
  flush_monitor_timing();
  LOGI("monitor: kernel exec trigger active (%s); init not traced", ZN_EXEC_DEV);
  return true;
}

static void zn_exec_stop(void) {
  if (zn_exec_fd >= 0) {
    close(zn_exec_fd);
    zn_exec_fd = -1;
  }
}

static bool prepare_environment() {
  FILE *orig_prop = fopen(ZN_MODULE_DIR "/module.prop", "r");
  if (orig_prop == NULL) {
    PLOGE("failed to open orig prop");

    return false;
  }

  bool after_description = false;

  char line[1024];
  while (fgets(line, sizeof(line), orig_prop) != NULL) {
    if (strncmp(line, "description=", strlen("description=")) == 0) {
      append_str(pre_section, sizeof(pre_section), "description=");

      /* INFO: The monitor may have restarted: drop status prefixes ("[Monitor: ..] ") it
                 wrote earlier, otherwise they pile up on every restart. */
      const char *desc = line + strlen("description=");
      while (desc[0] == '[') {
        const char *end = strstr(desc, "] ");
        if (end == NULL || strncmp(desc, "[Monitor:", strlen("[Monitor:")) != 0) break;

        desc = end + 2;
      }

      append_str(post_section, sizeof(post_section), desc);
      after_description = true;

      continue;
    }

    if (after_description) append_str(post_section, sizeof(post_section), line);
    else append_str(pre_section, sizeof(pre_section), line);
  }

  fclose(orig_prop);

  return true;
}

void init_monitor() {
  LOGI("ReZygisk %s", ZKSU_VERSION);

  if (!prepare_environment()) exit(1);

  if (!monitor_events_init()) {
    LOGE("failed to create epoll instance");
    exit(1);
  }

  if (!rezygiskd_listener_init()) {
    LOGE("failed to create socket");

    close(monitor_epoll_fd);

    exit(1);
  }

  if (!monitor_events_register_event(rezygiskd_listener_callback, monitor_sock_fd, EPOLLIN | EPOLLET)) {
    LOGE("failed to register control socket event");
    rezygiskd_listener_stop();
    close(monitor_epoll_fd);
    exit(1);
  }

  if (sigchld_listener_init() == false) {
    LOGE("failed to create signalfd");

    rezygiskd_listener_stop();
    close(monitor_epoll_fd);

    exit(1);
  }

  if (!monitor_events_register_event(sigchld_listener_callback, sigchld_signal_fd, EPOLLIN | EPOLLET)) {
    LOGE("failed to register sigchld event");
    rezygiskd_listener_stop();
    sigchld_listener_stop();
    close(monitor_epoll_fd);
    exit(1);
  }

  /* INFO: Prefer the kernel exec trigger (/dev/zn_exec from zn_spoof.ko) so init
             (pid 1) is never ptraced at all. Fall back to PTRACE_SEIZE on init if
             the LKM is disabled or unavailable. */
  if (!zn_exec_init()) {
    if (!claim_init_tracer()) {
      rezygiskd_listener_stop();
      sigchld_listener_stop();
      close(monitor_epoll_fd);

      exit(1);
    }
    flush_monitor_timing();
  }

  monitor_events_loop();

  /* INFO: Once it stops the loop, we cannot access the epool data, so we
             either manually call the stops or save to a structure. */
  zn_exec_stop();
  rezygiskd_listener_stop();
  sigchld_listener_stop();

  if (status64.daemon_info) free(status64.daemon_info);
  if (status64.daemon_error_info) free(status64.daemon_error_info);

  if (environment_information64.root_impl) free((void *)environment_information64.root_impl);
  if (environment_information64.modules) {
    for (uint32_t i = 0; i < environment_information64.modules_len; i++) {
      free((void *)environment_information64.modules[i]);
    }
    free((void *)environment_information64.modules);
  }

  LOGI("Terminating ReZygisk monitor");
}

int send_control_command(enum rezygiskd_command cmd) {
  int sockfd = socket(PF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (sockfd == -1) return -1;

  struct sockaddr_un addr = {
    .sun_family = AF_UNIX,
    .sun_path = { 0 }
  };

  int n = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s/%s", rezygiskd_get_path(), SOCKET_NAME);
  if (n <= 0 || (size_t)n >= sizeof(addr.sun_path)) {
    close(sockfd);
    return -1;
  }

  socklen_t socklen = sizeof(sa_family_t) + (socklen_t)n;

  uint8_t cmd_op = cmd;
  ssize_t nsend = sendto(sockfd, (void *)&cmd_op, sizeof(cmd_op), 0, (struct sockaddr *)&addr, socklen);

  close(sockfd);

  return nsend != sizeof(cmd_op) ? -1 : 0;
}
