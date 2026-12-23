#include "monitor_policy.h"

bool zygote_limiter_hit(struct zygote_limiter *l, int64_t now_sec) {
  if (now_sec - l->last_sec < ZYGOTE_LIMITER_WINDOW_SEC)
    l->count++;
  else
    l->count = 0;

  l->last_sec = now_sec;

  return l->count >= ZYGOTE_LIMITER_MAX_RETRY;
}

void zygote_limiter_reset(struct zygote_limiter *l) {
  l->count = 0;
  l->last_sec = INT64_MIN / 2; /* any later start is "long after" */
}

bool daemon_respawn_allowed(struct daemon_respawn *r, int64_t now_sec) {
  /* Forget respawns older than the window. */
  int kept = 0;
  for (int i = 0; i < r->count; i++) {
    if (now_sec - r->at_sec[i] < DAEMON_RESPAWN_WINDOW_SEC) r->at_sec[kept++] = r->at_sec[i];
  }
  r->count = kept;

  if (r->count >= DAEMON_RESPAWN_MAX) return false;

  r->at_sec[r->count++] = now_sec;

  return true;
}

bool zygote_launch_is_restart(const struct zygote_launch *z) {
  return z->started_once;
}

void zygote_launch_committed(struct zygote_launch *z) {
  z->started_once = true;
}

struct monitor_step monitor_ctl_start(enum monitor_state cur, bool kexec) {
  struct monitor_step s = { .next = cur, .action = MA_NONE, .clear_reason = false, .set_user_reason = false };

  if (kexec) {
    s.next = MS_TRACING;
    s.action = MA_SYNC_TARGETS;
    s.clear_reason = true;
  } else if (cur == MS_STOPPING) {
    s.next = MS_TRACING;
    s.clear_reason = true;
  } else if (cur == MS_STOPPED) {
    s.next = MS_TRACING;
    s.action = MA_SEIZE_INIT;
    s.clear_reason = true;
  }

  return s;
}

struct monitor_step monitor_ctl_stop(enum monitor_state cur, bool kexec) {
  struct monitor_step s = { .next = cur, .action = MA_NONE, .clear_reason = false, .set_user_reason = false };

  if (cur != MS_TRACING) return s;

  s.set_user_reason = true;
  if (kexec) {
    s.next = MS_STOPPED;
  } else {
    s.next = MS_STOPPING;
    s.action = MA_INTERRUPT_INIT;
  }

  return s;
}

bool monitor_sender_ok(bool have_cred, unsigned int uid) {
  return have_cred && uid == 0;
}

char *sanitize_prop_text(char *s) {
  for (unsigned char *p = (unsigned char *)s; *p; p++) {
    if (*p < 0x20 || *p == 0x7f) *p = ' ';
  }

  return s;
}
