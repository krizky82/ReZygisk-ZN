#include "zn_guard.h"

#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static const int k_guard_signals[] = { SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT, SIGTRAP };
#define GUARD_SIGNALS (sizeof(k_guard_signals) / sizeof(k_guard_signals[0]))

static pthread_mutex_t g_guard_lock = PTHREAD_MUTEX_INITIALIZER;
static sigjmp_buf g_guard_env;
static _Atomic sig_atomic_t g_guard_active;
static _Atomic pid_t g_guard_tid;
static volatile int g_guard_sig;
static volatile uintptr_t g_guard_addr;
static struct sigaction g_guard_old[32];

static pid_t guard_gettid(void) {
  return (pid_t)syscall(SYS_gettid);
}

static void guard_handler(int sig, siginfo_t *info, void *uctx) {
  if (atomic_load_explicit(&g_guard_active, memory_order_acquire) &&
      guard_gettid() == atomic_load_explicit(&g_guard_tid, memory_order_acquire)) {
    g_guard_sig = sig;
    g_guard_addr = info ? (uintptr_t)info->si_addr : 0;
    siglongjmp(g_guard_env, 1);
  }

  if (sig >= 0 && sig < 32) {
    const struct sigaction *old = &g_guard_old[sig];
    if (old->sa_flags & SA_SIGINFO) {
      if (old->sa_sigaction) {
        old->sa_sigaction(sig, info, uctx);

        return;
      }
    } else if (old->sa_handler != SIG_DFL && old->sa_handler != SIG_IGN) {
      old->sa_handler(sig);

      return;
    } else if (old->sa_handler == SIG_IGN) {
      return;
    }
  }

  /* INFO: Default disposition: if another thread is actively guarded, avoid globally
             disarming the guard handler; otherwise restore SIG_DFL via sigaction. */
  if (atomic_load_explicit(&g_guard_active, memory_order_acquire)) {
    syscall(SYS_exit_group, 128 + (sig & 0x7f));
  }
  struct sigaction dfl;
  memset(&dfl, 0, sizeof(dfl));
  dfl.sa_handler = SIG_DFL;
  sigemptyset(&dfl.sa_mask);
  sigaction(sig, &dfl, NULL);
  if (!info || info->si_code <= 0) raise(sig);
}

int zn_run_guarded(zn_guarded_fn fn, void *arg, uintptr_t *fault_addr) {
  if (fault_addr) *fault_addr = 0;

  if (pthread_mutex_trylock(&g_guard_lock) != 0) {
    fn(arg);

    return 0;
  }

  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_sigaction = guard_handler;
  sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
  sigemptyset(&sa.sa_mask);

  int installed = 0;
  for (size_t i = 0; i < GUARD_SIGNALS; i++) {
    if (sigaction(k_guard_signals[i], &sa, &g_guard_old[k_guard_signals[i]]) == 0) installed |= 1 << i;
  }

  int result = 0;
  atomic_store_explicit(&g_guard_tid, guard_gettid(), memory_order_release);
  g_guard_sig = 0;
  g_guard_addr = 0;

  if (sigsetjmp(g_guard_env, 1) == 0) {
    atomic_store_explicit(&g_guard_active, 1, memory_order_release);
    fn(arg);
    atomic_store_explicit(&g_guard_active, 0, memory_order_release);
  } else {
    atomic_store_explicit(&g_guard_active, 0, memory_order_release);
    result = g_guard_sig ? g_guard_sig : SIGSEGV;
    if (fault_addr) *fault_addr = g_guard_addr;
  }

  for (size_t i = 0; i < GUARD_SIGNALS; i++) {
    if (installed & (1 << i)) sigaction(k_guard_signals[i], &g_guard_old[k_guard_signals[i]], NULL);
  }

  pthread_mutex_unlock(&g_guard_lock);

  return result;
}
