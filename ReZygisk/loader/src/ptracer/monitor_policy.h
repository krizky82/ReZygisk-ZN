#ifndef MONITOR_POLICY_H
#define MONITOR_POLICY_H

/* Pure decision logic of the init monitor: no syscalls, no globals, time passed in. Host-tested
   (tests/monitor_policy_test.c); monitor.c owns all I/O and calls these. */

#include <stdbool.h>
#include <stdint.h>

/* RULE-002: zygote restart limiter. Counts consecutive starts less than 30 s apart. */
#define ZYGOTE_LIMITER_MAX_RETRY 4
#define ZYGOTE_LIMITER_WINDOW_SEC 30

struct zygote_limiter {
  int64_t last_sec;
  int count;
};

/* Record a zygote start at `now_sec` (monotonic). True once the limit is reached (5th rapid start). */
bool zygote_limiter_hit(struct zygote_limiter *l, int64_t now_sec);

/* `ctl start` forgets earlier starts, so a deliberate restart cannot trip the limiter at once. */
void zygote_limiter_reset(struct zygote_limiter *l);

/* RULE-034: the daemon may be respawned at most 3 times in 60 s. */
#define DAEMON_RESPAWN_MAX 3
#define DAEMON_RESPAWN_WINDOW_SEC 60

struct daemon_respawn {
  int64_t at_sec[DAEMON_RESPAWN_MAX];
  int count;
};

/* Ask to respawn a dead daemon at `now_sec`. True (and recorded) when under the limit. */
bool daemon_respawn_allowed(struct daemon_respawn *r, int64_t now_sec);

/* RULE-033: the tracer gets `--restart` only after an earlier launch really happened. */
struct zygote_launch {
  bool started_once;
};

bool zygote_launch_is_restart(const struct zygote_launch *z);
/* Call once the tracer process was successfully forked. */
void zygote_launch_committed(struct zygote_launch *z);

/* RULE-031: `ctl start` / `ctl stop` transitions. States mirror enum ptracer_tracing_state. */
enum monitor_state { MS_TRACING = 0, MS_STOPPING = 1, MS_STOPPED = 2, MS_EXITING = 3 };

enum monitor_action {
  MA_NONE,
  MA_SYNC_TARGETS,   /* kexec mode: resync rules */
  MA_SEIZE_INIT,     /* ptrace mode, was STOPPED: seize init again; the caller checks the result */
  MA_INTERRUPT_INIT, /* ptrace mode: interrupt init so it detaches */
};

struct monitor_step {
  enum monitor_state next;
  enum monitor_action action;
  bool clear_reason;   /* forget the previous stop reason */
  bool set_user_reason; /* stop reason becomes "user requested" */
};

struct monitor_step monitor_ctl_start(enum monitor_state cur, bool kexec);
struct monitor_step monitor_ctl_stop(enum monitor_state cur, bool kexec);

/* Control-socket sender policy: only root may drive the monitor (Q15). */
bool monitor_sender_ok(bool have_cred, unsigned int uid);

/* SEC-008: make `s` safe as one module.prop value — control bytes (incl. CR/LF) become spaces.
 * Bytes >= 0x80 are left alone so UTF-8 status icons survive. Returns s. */
char *sanitize_prop_text(char *s);

#endif /* MONITOR_POLICY_H */
