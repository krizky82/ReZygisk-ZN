#ifndef ZN_GUARD_H
#define ZN_GUARD_H

#include <stdint.h>

typedef void (*zn_guarded_fn)(void *arg);

/* INFO: Runs fn(arg) and survives a fatal signal raised by it on the calling thread
           (SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT, SIGTRAP). Returns 0 when fn returned
           normally, otherwise the signal number; *fault_addr receives si_addr when
           available. Faults on other threads, or outside the call, reach the handlers that
           were installed before. Not reentrant: a nested or concurrent call runs fn
           unguarded. The caller must treat any state fn touched as suspect. */
int zn_run_guarded(zn_guarded_fn fn, void *arg, uintptr_t *fault_addr);

#endif
