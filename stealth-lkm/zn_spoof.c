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

struct io_args {
  struct seq_file *m;
  struct task_struct *task;
};

static int io_entry_proc(struct kretprobe_instance *ri, struct pt_regs *regs) {
  struct io_args *args = (struct io_args *)ri->data;

  if (!enabled) return 0;

  args->m = (struct seq_file *)regs->regs[0];
  args->task = (struct task_struct *)regs->regs[3];

  return 0;
}

static int io_entry_do(struct kretprobe_instance *ri, struct pt_regs *regs) {
  struct io_args *args = (struct io_args *)ri->data;

  if (!enabled) return 0;

  args->task = (struct task_struct *)regs->regs[0];
  args->m = (struct seq_file *)regs->regs[1];

  return 0;
}

static int io_return(struct kretprobe_instance *ri, struct pt_regs *regs) {
  struct io_args *args = (struct io_args *)ri->data;
  struct task_struct *task = args->task;
  struct seq_file *m = args->m;
  unsigned int uid;
  int n;

  if (!enabled || !task || !m || !m->buf || !m->count) return 0;

  uid = from_kuid_munged(&init_user_ns, task_uid(task));
  if (target_uid != 0 ? uid != target_uid : (uid < 90000 || uid >= 100000)) return 0;

  /* Bound by the allocated size, not the used length (count+1 could overflow by a byte). */
  n = snprintf(m->buf, m->size,
               "rchar: 6\n"
               "wchar: 6\n"
               "syscr: 6\n"
               "syscw: 6\n"
               "read_bytes: 0\n"
               "write_bytes: 0\n"
               "cancelled_write_bytes: 0\n");
  if (n > 0 && (size_t)n < m->size) m->count = n;

  return 0;
}

static struct kretprobe io_kretprobes[] = {
  { .kp.symbol_name = "proc_tgid_io_accounting", .entry_handler = io_entry_proc,
    .handler = io_return, .data_size = sizeof(struct io_args) },
  { .kp.symbol_name = "proc_tid_io_accounting", .entry_handler = io_entry_proc,
    .handler = io_return, .data_size = sizeof(struct io_args) },
  { .kp.symbol_name = "do_io_accounting", .entry_handler = io_entry_do,
    .handler = io_return, .data_size = sizeof(struct io_args) },
};

static int __init zn_spoof_init(void) {
  for (size_t i = 0; i < ARRAY_SIZE(io_kretprobes); i++) {
    int ret = register_kretprobe(&io_kretprobes[i]);
    if (ret < 0)
      pr_alert("%s: register_kretprobe %s failed: %d\n", LOG_TAG,
               io_kretprobes[i].kp.symbol_name, ret);
  }

  pr_alert("%s: loaded\n", LOG_TAG);

  return 0;
}

static void __exit zn_spoof_exit(void) {
  for (size_t i = 0; i < ARRAY_SIZE(io_kretprobes); i++)
    unregister_kretprobe(&io_kretprobes[i]);

  pr_alert("%s: unloaded\n", LOG_TAG);
}

module_init(zn_spoof_init);
module_exit(zn_spoof_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Spoof selected app proc io counts for ptrace stealth");
