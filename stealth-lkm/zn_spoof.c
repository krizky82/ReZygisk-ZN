#include <linux/module.h>
#include <linux/kprobes.h>
#include <linux/seq_file.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/array_size.h>
#include <linux/cred.h>
#include <linux/uidgid.h>

#define LOG_TAG "zn-spoof"

static bool enabled = true;
module_param(enabled, bool, 0600);
MODULE_PARM_DESC(enabled, "enable io spoofing");

static unsigned int target_uid;
module_param(target_uid, uint, 0600);
MODULE_PARM_DESC(target_uid, "exact uid to spoof; 0 means isolated-service range 90000-99999");

static bool hide_tracerpid = true;
module_param(hide_tracerpid, bool, 0600);
MODULE_PARM_DESC(hide_tracerpid, "zero out TracerPid for hide_tracerpid_pid's /proc/<pid>/status");

static unsigned int hide_tracerpid_pid = 1;
module_param(hide_tracerpid_pid, uint, 0600);
MODULE_PARM_DESC(hide_tracerpid_pid, "pid (global ns) whose TracerPid line is reported as 0; default 1 (init)");

struct io_args {
  struct seq_file *m;
  struct task_struct *task;
};

static const char spoofed_io[] =
    "rchar: 6\n"
    "wchar: 6\n"
    "syscr: 6\n"
    "syscw: 6\n"
    "read_bytes: 0\n"
    "write_bytes: 0\n"
    "cancelled_write_bytes: 0\n";

static bool should_spoof_task(struct task_struct *task) {
  unsigned int uid, app_id, tgt;

  if (!task) return false;
  uid = from_kuid_munged(&init_user_ns, task_uid(task));
  tgt = READ_ONCE(target_uid);
  if (tgt != 0) return uid == tgt;
  app_id = uid % 100000U;
  return app_id >= 90000U && app_id < 100000U;
}

static int io_entry_proc(struct kretprobe_instance *ri, struct pt_regs *regs) {
  struct io_args *args = (struct io_args *)ri->data;
  struct task_struct *task = (struct task_struct *)regs->regs[3];

  if (!READ_ONCE(enabled) || !should_spoof_task(task)) return 1;

  args->m = (struct seq_file *)regs->regs[0];
  args->task = task;

  return 0;
}

static int io_entry_do(struct kretprobe_instance *ri, struct pt_regs *regs) {
  struct io_args *args = (struct io_args *)ri->data;
  struct task_struct *task = (struct task_struct *)regs->regs[0];

  if (!READ_ONCE(enabled) || !should_spoof_task(task)) return 1;

  args->task = task;
  args->m = (struct seq_file *)regs->regs[1];

  return 0;
}

static int io_return(struct kretprobe_instance *ri, struct pt_regs *regs) {
  struct io_args *args = (struct io_args *)ri->data;
  struct task_struct *task = args->task;
  struct seq_file *m = args->m;
  const size_t len = sizeof(spoofed_io) - 1;

  if (!READ_ONCE(enabled) || regs_return_value(regs) != 0) return 0;
  if (!task || !m || !m->buf || !m->count || seq_has_overflowed(m)) return 0;
  if (!should_spoof_task(task)) return 0;

  if (m->size <= len) return 0;

  memcpy(m->buf, spoofed_io, len);
  m->count = len;

  return 0;
}

/* --- TracerPid hiding -----------------------------------------------------
 * The ptrace monitor keeps init (pid 1) permanently seized, which is a known
 * detection signal: /proc/1/status normally never shows a tracer. Everything
 * else ReZygisk traces (zygote, ZN targets) is detached within milliseconds
 * by stop_and_detach_for_handoff(), so there is no persistent TracerPid to
 * hide for any other pid; this intentionally only ever touches pid 1.
 */

struct status_args {
  struct seq_file *m;
};

static bool should_hide_tracerpid(struct task_struct *task) {
  if (!task) return false;

  return task_tgid_nr(task) == READ_ONCE(hide_tracerpid_pid);
}

static int status_entry(struct kretprobe_instance *ri, struct pt_regs *regs) {
  struct status_args *args = (struct status_args *)ri->data;
  /* proc_pid_status(struct seq_file *m, struct pid_namespace *ns, struct pid *pid,
                      struct task_struct *task) */
  struct task_struct *task = (struct task_struct *)regs->regs[3];

  if (!READ_ONCE(enabled) || !READ_ONCE(hide_tracerpid) || !should_hide_tracerpid(task))
    return 1;

  args->m = (struct seq_file *)regs->regs[0];

  return 0;
}

/* Rewrite "TracerPid:\t<digits>\n" to "TracerPid:\t0\n" in place, shifting the
 * remainder of the already-rendered buffer left to absorb any length change. */
static void zero_tracerpid_line(struct seq_file *m) {
  static const char needle[] = "TracerPid:\t";
  const size_t needle_len = sizeof(needle) - 1;
  char *buf, *start, *digits, *nl;
  size_t digits_len, tail_len, shift;

  if (!m->buf || !m->count) return;

  buf = m->buf;
  start = memchr(buf, 'T', m->count);
  while (start) {
    size_t remaining = m->count - (size_t)(start - buf);
    if ((start == buf || start[-1] == '\n') &&
        remaining >= needle_len && memcmp(start, needle, needle_len) == 0)
      break;
    start = memchr(start + 1, 'T', remaining - 1);
  }
  if (!start) return;

  digits = start + needle_len;
  nl = memchr(digits, '\n', m->count - (size_t)(digits - buf));
  if (!nl) return;

  digits_len = (size_t)(nl - digits);
  if (digits_len == 1 && digits[0] == '0') return; /* already 0 */
  if (digits_len == 0) return;

  *digits = '0';
  tail_len = m->count - (size_t)(nl - buf);
  shift = digits_len - 1;
  if (shift > 0) {
    memmove(digits + 1, nl, tail_len);
    m->count -= shift;
  }
}

static int status_return(struct kretprobe_instance *ri, struct pt_regs *regs) {
  struct status_args *args = (struct status_args *)ri->data;
  struct seq_file *m = args->m;

  if (regs_return_value(regs) != 0) return 0;
  if (!m || seq_has_overflowed(m)) return 0;

  zero_tracerpid_line(m);

  return 0;
}

static struct kretprobe status_kretprobe = {
  .kp.symbol_name = "proc_pid_status",
  .entry_handler = status_entry,
  .handler = status_return,
  .data_size = sizeof(struct status_args),
  .maxactive = 64,
};
static bool status_probe_registered;

static struct kretprobe io_kretprobes[] = {
  { .kp.symbol_name = "proc_tgid_io_accounting", .entry_handler = io_entry_proc,
    .handler = io_return, .data_size = sizeof(struct io_args), .maxactive = 64 },
  { .kp.symbol_name = "proc_tid_io_accounting", .entry_handler = io_entry_proc,
    .handler = io_return, .data_size = sizeof(struct io_args), .maxactive = 64 },
  { .kp.symbol_name = "do_io_accounting", .entry_handler = io_entry_do,
    .handler = io_return, .data_size = sizeof(struct io_args), .maxactive = 64 },
};

static bool probe_registered[ARRAY_SIZE(io_kretprobes)];

static int __init zn_spoof_init(void) {
  int registered = 0;

  /* Prefer the non-static proc_* entry points; fall back to do_io_accounting if either fails. */
  for (size_t i = 0; i < 2; i++) {
    int ret = register_kretprobe(&io_kretprobes[i]);
    if (ret == 0) {
      probe_registered[i] = true;
      registered++;
    } else {
      pr_warn("%s: register_kretprobe %s failed: %d\n", LOG_TAG,
              io_kretprobes[i].kp.symbol_name, ret);
    }
  }

  if (registered < 2) {
    int ret = register_kretprobe(&io_kretprobes[2]);
    if (ret == 0) {
      for (size_t i = 0; i < 2; i++) {
        if (probe_registered[i]) {
          unregister_kretprobe(&io_kretprobes[i]);
          probe_registered[i] = false;
        }
      }
      probe_registered[2] = true;
      registered = 1;
    } else {
      pr_warn("%s: register_kretprobe %s failed: %d\n", LOG_TAG,
              io_kretprobes[2].kp.symbol_name, ret);
    }
  }

  {
    int ret = register_kretprobe(&status_kretprobe);
    if (ret == 0) {
      status_probe_registered = true;
      registered++;
    } else {
      pr_warn("%s: register_kretprobe proc_pid_status failed: %d\n", LOG_TAG, ret);
    }
  }

  if (registered == 0) return -ENOENT;

  pr_debug("%s: loaded (%d probes)\n", LOG_TAG, registered);

  return 0;
}

static void __exit zn_spoof_exit(void) {
  for (size_t i = 0; i < ARRAY_SIZE(io_kretprobes); i++) {
    if (probe_registered[i]) {
      unregister_kretprobe(&io_kretprobes[i]);
      probe_registered[i] = false;
    }
  }

  if (status_probe_registered) {
    unregister_kretprobe(&status_kretprobe);
    status_probe_registered = false;
  }

  pr_debug("%s: unloaded\n", LOG_TAG);
}

module_init(zn_spoof_init);
module_exit(zn_spoof_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Spoof selected app proc io counts for ptrace stealth");
