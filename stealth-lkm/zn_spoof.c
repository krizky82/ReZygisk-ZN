#include <linux/module.h>
#include <linux/kprobes.h>
#include <linux/seq_file.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/binfmts.h>
#include <linux/miscdevice.h>
#include <linux/fs.h>
#include <linux/poll.h>
#include <linux/uaccess.h>
#include <linux/wait.h>
#include <linux/spinlock.h>
#include <linux/pid.h>
#include <linux/string.h>
#include <linux/kernel.h>
#include <linux/cred.h>
#include <linux/uidgid.h>
#include <linux/utsname.h>

#define LOG_TAG "zn-spoof"

/* INFO: The kprobe targets (proc_pid_status, finalize_exec and the
           proc_*_io_accounting symbols) and the linux_binprm layout read by the
           exec hook are only known-good on GKI 5.10+ kernels. Reject older or
           mismatched kernels up front rather than loading a partial/half-working
           module that would make the UI report stealth ON incorrectly. */
static bool zn_kernel_supported(void) {
  unsigned int major = 0, minor = 0;

  if (sscanf(utsname()->release, "%u.%u", &major, &minor) != 2)
    return false;

  return (major == 5 && minor >= 10) || major > 5;
}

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

/* --- Kernel exec trigger (/dev/zn_exec) -----------------------------------
 * Replaces PTRACE_SEIZE on init (pid 1): when an init child execs app_process64
 * or a registered ZN target, stop it with SIGSTOP before userspace runs and
 * hand (pid, filename) to zygisk-ptrace64 monitor via /dev/zn_exec.
 * If no monitor has /dev/zn_exec open, the probe is a lock-free no-op.
 */

#define ZN_EXEC_MAX_TARGETS 64
#define ZN_EXEC_PATH_MAX    256
#define ZN_EXEC_QUEUE_SIZE  32

struct zn_exec_rule {
  bool by_name;
  char value[ZN_EXEC_PATH_MAX];
};

struct zn_exec_event {
  s32 pid;
  char path[ZN_EXEC_PATH_MAX];
};

static DEFINE_SPINLOCK(exec_lock);
static DECLARE_WAIT_QUEUE_HEAD(exec_wq);
static atomic_t exec_monitor_open = ATOMIC_INIT(0);

static struct zn_exec_rule exec_rules[ZN_EXEC_MAX_TARGETS];
static size_t exec_rule_count;

static struct zn_exec_event exec_queue[ZN_EXEC_QUEUE_SIZE];
static struct pid *exec_q_pids[ZN_EXEC_QUEUE_SIZE];
static unsigned int exec_q_head;
static unsigned int exec_q_tail;
/* Ring buffer of most recent tasks handed to userspace: if the monitor dies before
 * resuming them, release sends SIGCONT to each tracked struct pid (no PID reuse). */
static struct pid *exec_handed_out[ZN_EXEC_QUEUE_SIZE];
static unsigned int exec_handed_head;

static bool exec_matches_locked(const char *filename) {
  const char *slash, *base;
  size_t i;

  if (!filename || !filename[0]) return false;
  if (strcmp(filename, "/system/bin/app_process64") == 0) return true;

  slash = strrchr(filename, '/');
  base = slash ? slash + 1 : filename;

  for (i = 0; i < exec_rule_count; i++) {
    if (exec_rules[i].by_name) {
      if (strcmp(base, exec_rules[i].value) == 0) return true;
    } else {
      if (strcmp(filename, exec_rules[i].value) == 0) return true;
    }
  }
  return false;
}

static int finalize_exec_pre(struct kprobe *p, struct pt_regs *regs) {
  struct linux_binprm *bprm;
  struct task_struct *parent;
  const char *filename;
  unsigned long flags;
  unsigned int next_head;
  bool matched = false;
  bool queued = false;

  if (!atomic_read(&exec_monitor_open)) return 0;

  /* Only intercept direct children of init (pid 1), matching PTRACE_O_TRACEFORK on init. */
  rcu_read_lock();
  parent = rcu_dereference(current->real_parent);
  if (!parent || task_tgid_nr(parent) != 1) {
    rcu_read_unlock();
    return 0;
  }
  rcu_read_unlock();

  bprm = (struct linux_binprm *)regs->regs[0];
  if (!bprm || !bprm->filename) return 0;
  filename = bprm->filename;

  spin_lock_irqsave(&exec_lock, flags);
  if (atomic_read(&exec_monitor_open) && exec_matches_locked(filename)) {
    matched = true;
    next_head = (exec_q_head + 1) % ZN_EXEC_QUEUE_SIZE;
    if (next_head != exec_q_tail) {
      exec_queue[exec_q_head].pid = task_tgid_nr(current);
      strscpy_pad(exec_queue[exec_q_head].path, filename, ZN_EXEC_PATH_MAX);
      exec_q_pids[exec_q_head] = get_pid(task_tgid(current));
      exec_q_head = next_head;
      queued = true;
      /* Stop under exec_lock: zn_exec_release() drains the queue under this lock before it
       * sends SIGCONT, so a SIGSTOP sent after unlocking could land after that SIGCONT and
       * leave the task stopped forever. */
      send_sig(SIGSTOP, current, 1);
    }
  }
  spin_unlock_irqrestore(&exec_lock, flags);

  if (matched && queued) wake_up_interruptible(&exec_wq);

  return 0;
}

static struct kprobe exec_kprobe = {
  .symbol_name = "finalize_exec",
  .pre_handler = finalize_exec_pre,
};
static bool exec_probe_registered;

static int zn_exec_open(struct inode *inode, struct file *file) {
  unsigned long flags;
  int ret = 0;

  if (!uid_eq(current_euid(), GLOBAL_ROOT_UID) || !capable(CAP_SYS_PTRACE)) return -EPERM;

  spin_lock_irqsave(&exec_lock, flags);
  if (atomic_read(&exec_monitor_open) != 0)
    ret = -EBUSY;
  else
    atomic_set(&exec_monitor_open, 1);
  spin_unlock_irqrestore(&exec_lock, flags);

  return ret;
}

static int zn_exec_release(struct inode *inode, struct file *file) {
  unsigned long flags;
  struct pid *pending[ZN_EXEC_QUEUE_SIZE * 2];
  size_t count = 0, i;

  spin_lock_irqsave(&exec_lock, flags);
  while (exec_q_tail != exec_q_head && count < ZN_EXEC_QUEUE_SIZE) {
    if (exec_q_pids[exec_q_tail]) {
      pending[count++] = exec_q_pids[exec_q_tail];
      exec_q_pids[exec_q_tail] = NULL;
    }
    exec_q_tail = (exec_q_tail + 1) % ZN_EXEC_QUEUE_SIZE;
  }
  for (i = 0; i < ZN_EXEC_QUEUE_SIZE && count < ZN_EXEC_QUEUE_SIZE * 2; i++) {
    if (exec_handed_out[i]) {
      pending[count++] = exec_handed_out[i];
      exec_handed_out[i] = NULL;
    }
  }
  exec_handed_head = 0;
  exec_rule_count = 0;
  atomic_set(&exec_monitor_open, 0);
  spin_unlock_irqrestore(&exec_lock, flags);

  /* Resume any tasks that were stopped right before the monitor exited. */
  rcu_read_lock();
  for (i = 0; i < count; i++) {
    struct task_struct *t = pid_task(pending[i], PIDTYPE_PID);
    if (t) send_sig(SIGCONT, t, 1);
  }
  rcu_read_unlock();

  for (i = 0; i < count; i++) put_pid(pending[i]);

  return 0;
}

static ssize_t zn_exec_read(struct file *file, char __user *ubuf, size_t len, loff_t *ppos) {
  struct zn_exec_event ev;
  struct pid *evicted = NULL;
  unsigned long flags;
  bool got = false;

  if (len < sizeof(ev)) return -EINVAL;

  for (;;) {
    spin_lock_irqsave(&exec_lock, flags);
    if (exec_q_tail != exec_q_head) {
      ev = exec_queue[exec_q_tail];
      evicted = exec_handed_out[exec_handed_head];
      exec_handed_out[exec_handed_head] = exec_q_pids[exec_q_tail];
      exec_q_pids[exec_q_tail] = NULL;
      exec_handed_head = (exec_handed_head + 1) % ZN_EXEC_QUEUE_SIZE;
      exec_q_tail = (exec_q_tail + 1) % ZN_EXEC_QUEUE_SIZE;
      got = true;
    }
    spin_unlock_irqrestore(&exec_lock, flags);

    if (evicted) {
      put_pid(evicted);
      evicted = NULL;
    }

    if (got) break;
    if (file->f_flags & O_NONBLOCK) return -EAGAIN;
    if (wait_event_interruptible(exec_wq, exec_q_tail != exec_q_head))
      return -ERESTARTSYS;
  }

  if (copy_to_user(ubuf, &ev, sizeof(ev))) return -EFAULT;
  return (ssize_t)sizeof(ev);
}

static ssize_t zn_exec_write(struct file *file, const char __user *ubuf, size_t len, loff_t *ppos) {
  char *kbuf, *p, *line;
  struct zn_exec_rule *new_rules;
  size_t new_count = 0;
  unsigned long flags;

  if (len > 16384) return -EINVAL;
  kbuf = memdup_user_nul(ubuf, len);
  if (IS_ERR(kbuf)) return PTR_ERR(kbuf);

  new_rules = kcalloc(ZN_EXEC_MAX_TARGETS, sizeof(*new_rules), GFP_KERNEL);
  if (!new_rules) {
    kfree(kbuf);
    return -ENOMEM;
  }

  p = kbuf;
  while ((line = strsep(&p, "\n")) != NULL && new_count < ZN_EXEC_MAX_TARGETS) {
    if ((line[0] == 'N' || line[0] == 'P') && line[1] == ':' && line[2] != '\0') {
      new_rules[new_count].by_name = (line[0] == 'N');
      strscpy(new_rules[new_count].value, line + 2, ZN_EXEC_PATH_MAX);
      new_count++;
    }
  }

  spin_lock_irqsave(&exec_lock, flags);
  memcpy(exec_rules, new_rules, new_count * sizeof(*new_rules));
  exec_rule_count = new_count;
  spin_unlock_irqrestore(&exec_lock, flags);

  kfree(new_rules);
  kfree(kbuf);
  return (ssize_t)len;
}

static __poll_t zn_exec_poll(struct file *file, poll_table *wait) {
  unsigned long flags;
  __poll_t mask = 0;

  poll_wait(file, &exec_wq, wait);
  spin_lock_irqsave(&exec_lock, flags);
  if (exec_q_tail != exec_q_head) mask |= EPOLLIN | EPOLLRDNORM;
  spin_unlock_irqrestore(&exec_lock, flags);
  return mask;
}

static const struct file_operations zn_exec_fops = {
  .owner   = THIS_MODULE,
  .open    = zn_exec_open,
  .release = zn_exec_release,
  .read    = zn_exec_read,
  .write   = zn_exec_write,
  .poll    = zn_exec_poll,
};

static struct miscdevice zn_exec_dev = {
  .minor = MISC_DYNAMIC_MINOR,
  .name  = "zn_exec",
  .fops  = &zn_exec_fops,
  .mode  = 0600,
};
static bool exec_dev_registered;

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
  int registered = 0, io_registered = 0;

  if (!zn_kernel_supported()) {
    pr_warn("%s: unsupported kernel %s; refusing to load\n", LOG_TAG, utsname()->release);

    return -ENOSYS;
  }

  /* Prefer the non-static proc_* entry points; fall back to do_io_accounting if either fails. */
  for (size_t i = 0; i < 2; i++) {
    int ret = register_kretprobe(&io_kretprobes[i]);
    if (ret == 0) {
      probe_registered[i] = true;
      registered++;
      io_registered++;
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
      io_registered = 1;
    } else {
      pr_warn("%s: register_kretprobe %s failed: %d\n", LOG_TAG,
              io_kretprobes[2].kp.symbol_name, ret);
    }
  }

  /* No io-accounting probe means the main stealth function is absent; fail closed
     instead of letting /proc/modules report a loaded but useless module. */
  if (io_registered == 0) {
    pr_warn("%s: no io accounting probe available; refusing to load\n", LOG_TAG);
    return -ENOENT;
  }

  {
    int ret = register_kretprobe(&status_kretprobe);
    if (ret == 0) {
      status_probe_registered = true;
      registered++;
    } else {
      pr_warn("%s: register_kretprobe proc_pid_status failed: %d\n", LOG_TAG, ret);
      goto unwind;
    }
  }

  {
    int ret = register_kprobe(&exec_kprobe);
    if (ret != 0) {
      /* Fallback for GKI 6.6-6.12+ Clang LTO kernels where static finalize_exec may be inlined. */
      exec_kprobe.symbol_name = "security_bprm_committed_creds";
      exec_kprobe.addr = NULL;
      ret = register_kprobe(&exec_kprobe);
    }
    if (ret == 0) {
      exec_probe_registered = true;
      ret = misc_register(&zn_exec_dev);
      if (ret == 0) {
        exec_dev_registered = true;
        registered++;
      } else {
        pr_debug("%s: misc_register failed: %d\n", LOG_TAG, ret);
        unregister_kprobe(&exec_kprobe);
        exec_probe_registered = false;
      }
    } else {
      pr_debug("%s: register_kprobe exec failed: %d\n", LOG_TAG, ret);
    }
  }

  /* INFO: Fail closed. Partial stealth is worse than none: the UI would report
           stealth ON while a hook is missing. On unsupported kernels the probe
           symbols above are absent, so this is also a kernel-version guard. */
  if (registered == 0 || !status_probe_registered || !exec_probe_registered) {
    pr_debug("%s: required probes unavailable; refusing to load\n", LOG_TAG);
    goto unwind;
  }

  pr_debug("%s: loaded (%d probes)\n", LOG_TAG, registered);

  return 0;

unwind:
  /* INFO: init returning an error does NOT call module_exit, so release every
           probe/mdevice we registered before bailing out. */
  if (exec_dev_registered) {
    misc_deregister(&zn_exec_dev);
    exec_dev_registered = false;
  }
  if (exec_probe_registered) {
    unregister_kprobe(&exec_kprobe);
    exec_probe_registered = false;
  }
  if (status_probe_registered) {
    unregister_kretprobe(&status_kretprobe);
    status_probe_registered = false;
  }
  for (size_t i = 0; i < ARRAY_SIZE(io_kretprobes); i++) {
    if (probe_registered[i]) {
      unregister_kretprobe(&io_kretprobes[i]);
      probe_registered[i] = false;
    }
  }

  return -ENOENT;
}

static void __exit zn_spoof_exit(void) {
  if (exec_dev_registered) {
    misc_deregister(&zn_exec_dev);
    exec_dev_registered = false;
  }
  if (exec_probe_registered) {
    unregister_kprobe(&exec_kprobe);
    exec_probe_registered = false;
  }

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
MODULE_DESCRIPTION("Android runtime procfs helper");
