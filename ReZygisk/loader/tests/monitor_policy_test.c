#include <stdio.h>
#include <string.h>

#include "monitor_policy.h"

static int failures = 0;
static int executed = 0;
#define CHECK(c) do { executed++; if (!(c)) { fprintf(stderr, "FAIL %d: %s\n", __LINE__, #c); failures++; } } while (0)

/* RULE-002 */
static void limiter(void) {
  struct zygote_limiter l = { 0 };
  /* First start long after boot: counter 0. Then gaps under 30 s: 1, 2, 3, and the 5th start trips. */
  CHECK(!zygote_limiter_hit(&l, 1000)); CHECK(l.count == 0);
  CHECK(!zygote_limiter_hit(&l, 1010)); CHECK(l.count == 1);
  CHECK(!zygote_limiter_hit(&l, 1020)); CHECK(l.count == 2);
  CHECK(!zygote_limiter_hit(&l, 1030)); CHECK(l.count == 3);
  CHECK(zygote_limiter_hit(&l, 1040));  CHECK(l.count == 4);
  /* A gap of exactly 30 s resets; 29 s does not. */
  CHECK(!zygote_limiter_hit(&l, 1070)); CHECK(l.count == 0);
  CHECK(!zygote_limiter_hit(&l, 1099)); CHECK(l.count == 1);
  CHECK(!zygote_limiter_hit(&l, 1129)); CHECK(l.count == 0);

  /* ctl start resets the history: the next start cannot trip at once. */
  struct zygote_limiter m = { 0 };
  for (int t = 100; t <= 130; t += 10) zygote_limiter_hit(&m, t);
  CHECK(m.count == 3);
  zygote_limiter_reset(&m);
  CHECK(!zygote_limiter_hit(&m, 131)); CHECK(m.count == 0);
  CHECK(!zygote_limiter_hit(&m, 140));
  CHECK(!zygote_limiter_hit(&m, 150));
  CHECK(!zygote_limiter_hit(&m, 160));
  CHECK(zygote_limiter_hit(&m, 170));
}

/* RULE-034 */
static void respawn(void) {
  struct daemon_respawn r = { .count = 0 };
  CHECK(daemon_respawn_allowed(&r, 100));
  CHECK(daemon_respawn_allowed(&r, 110));
  CHECK(daemon_respawn_allowed(&r, 120));
  CHECK(!daemon_respawn_allowed(&r, 130));   /* 4th in 60 s */
  CHECK(!daemon_respawn_allowed(&r, 159));   /* oldest (100) still inside the window */
  CHECK(daemon_respawn_allowed(&r, 160));    /* 100 aged out (60 s): one slot free */
  CHECK(!daemon_respawn_allowed(&r, 161));
  CHECK(daemon_respawn_allowed(&r, 1000));   /* long quiet time: all forgotten */
  CHECK(r.count == 1);
}

/* RULE-033 */
static void launch(void) {
  struct zygote_launch z = { 0 };
  CHECK(!zygote_launch_is_restart(&z));
  /* A failed fork never calls committed(): the next launch is still a first start. */
  CHECK(!zygote_launch_is_restart(&z));
  zygote_launch_committed(&z);
  CHECK(zygote_launch_is_restart(&z));
}

static bool same(struct monitor_step a, enum monitor_state n, enum monitor_action act, bool clr, bool usr) {
  return a.next == n && a.action == act && a.clear_reason == clr && a.set_user_reason == usr;
}

/* RULE-031 */
static void state_machine(void) {
  /* start: ptrace mode */
  CHECK(same(monitor_ctl_start(MS_TRACING, false), MS_TRACING, MA_NONE, false, false));
  CHECK(same(monitor_ctl_start(MS_STOPPING, false), MS_TRACING, MA_NONE, true, false));
  CHECK(same(monitor_ctl_start(MS_STOPPED, false), MS_TRACING, MA_SEIZE_INIT, true, false));
  CHECK(same(monitor_ctl_start(MS_EXITING, false), MS_EXITING, MA_NONE, false, false));
  /* start: kexec mode always resyncs and clears the reason */
  CHECK(same(monitor_ctl_start(MS_STOPPED, true), MS_TRACING, MA_SYNC_TARGETS, true, false));
  CHECK(same(monitor_ctl_start(MS_TRACING, true), MS_TRACING, MA_SYNC_TARGETS, true, false));
  /* stop */
  CHECK(same(monitor_ctl_stop(MS_TRACING, false), MS_STOPPING, MA_INTERRUPT_INIT, false, true));
  CHECK(same(monitor_ctl_stop(MS_TRACING, true), MS_STOPPED, MA_NONE, false, true));
  CHECK(same(monitor_ctl_stop(MS_STOPPING, false), MS_STOPPING, MA_NONE, false, false));
  CHECK(same(monitor_ctl_stop(MS_STOPPED, false), MS_STOPPED, MA_NONE, false, false));
  CHECK(same(monitor_ctl_stop(MS_EXITING, true), MS_EXITING, MA_NONE, false, false));
}

static void sender_and_prop(void) {
  CHECK(monitor_sender_ok(true, 0));
  CHECK(!monitor_sender_ok(true, 2000));
  CHECK(!monitor_sender_ok(true, 10123));
  CHECK(!monitor_sender_ok(false, 0)); /* no credentials -> reject even if uid field is 0 */

  char a[] = "ok\nversion=evil\r\x1b[0m\x7f";
  sanitize_prop_text(a);
  CHECK(strchr(a, '\n') == NULL && strchr(a, '\r') == NULL && strchr(a, '\x1b') == NULL && strchr(a, '\x7f') == NULL);
  CHECK(strncmp(a, "ok version=evil", 15) == 0);
  char u[] = "\xe2\x9c\x85 fine";
  sanitize_prop_text(u);
  CHECK(strcmp(u, "\xe2\x9c\x85 fine") == 0); /* UTF-8 icons untouched */
  char e[] = "";
  CHECK(strcmp(sanitize_prop_text(e), "") == 0);
}

int main(void) {
  limiter();
  respawn();
  launch();
  state_machine();
  sender_and_prop();
  printf("monitor policy cases executed: %d\n", executed);
  if (executed < 40) {
    fprintf(stderr, "too few cases executed (%d)\n", executed);
    return 1;
  }
  printf(failures ? "FAILED %d\n" : "ALL PASSED\n", failures);
  return failures != 0;
}
