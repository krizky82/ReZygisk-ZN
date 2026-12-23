#ifndef HYOS_RUNTIME_H
#define HYOS_RUNTIME_H

#include "zygisk_next_api.h"

/* INFO: HyperOS (HyOS) runtime for the ReZygisk ZN loader. Active only when the
           loader runs inside /system_ext/bin/hyos_spawner. A module obtains it
           via api->getRuntime(), checks type == ZN_RUNTIME_HYOS, and registers
           a ZygiskNextHyosModule through runtime->registerModule. Its
           onAppSpecialized then fires in each app the spawner forks, after the
           SELinux context is applied.

         Ported from ZNNext (GPL-3.0-or-later) loader/src/hyos, simplified:
           fork children are tracked via pthread_atfork and
           selinux_android_setcontext is intercepted with the inline engine. */

/* INFO: Called once at loader entry with the current program path; decides
           whether this process is the HyOS spawner. */
void zn_hyos_init(const char *program);

/* INFO: App-child companion request via the spawner broker; fd or -1. */
int zn_hyos_broker_connect(const char *id);

/* INFO: App child: unmap the shared request table once no more connects are needed. */
void zn_hyos_broker_release(void);

/* INFO: True in a forked HyOS app child (authoritative companion-path signal). */
bool zn_hyos_in_child(void);

/* INFO: Returns the HyOS runtime when active, otherwise NULL. */
const struct ZygiskNextRuntime *zn_hyos_runtime(void);

#endif /* HYOS_RUNTIME_H */
