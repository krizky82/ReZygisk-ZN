#ifndef INLINE_HOOK_H
#define INLINE_HOOK_H

#include <stdbool.h>

/* INFO: Self-contained arm64 inline hook used by the ZN loader. Returns false
           on any architecture other than aarch64, if the target is already
           hooked, or if the prologue cannot be stolen safely. */
bool ih_hook(void *target, void *replacement, void **original);
bool ih_unhook(void *target);

/* Release g_ih_lock if the calling thread still owns it after a module fault longjmp. */
void ih_release_stale_locks(void);

#endif /* INLINE_HOOK_H */
