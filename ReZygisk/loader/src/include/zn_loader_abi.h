#ifndef ZN_LOADER_ABI_H
#define ZN_LOADER_ABI_H

#include <stdint.h>

/* INFO: Native ReZygisk <-> ZN-loader contract. The root-side injector builds a
           struct zn_plan in a freshly mmap'd page inside the target, writes it
           with write_proc, and passes its address as arg0 to the loader's
           exported `entry` symbol via remote_call. The library bytes for each
           module are pumped into the target ahead of time as remote memfds; only
           the resulting target fd numbers travel in the plan.

         This is ReZygisk's own format -- it is intentionally NOT ZNNext's "ZNN1"
           blob. Both sides are compiled from this one header so they always
           agree. */

#define ZN_PLAN_MAGIC    0x315A4E52u /* "RZN1" little-endian */
#define ZN_PLAN_VERSION  2u
#define ZN_MAX_MODULES   32
#define ZN_ID_MAX        64
#define ZN_LIB_REL_MAX   128

struct zn_module_slot {
  int32_t lib_fd;          /* INFO: memfd in the target holding the module .so */
  int32_t companion;       /* INFO: 0 or 1 */
  char    id[ZN_ID_MAX];   /* INFO: module id (its /data/adb/modules dir name) */
  char    lib_rel[ZN_LIB_REL_MAX]; /* INFO: matched relative library from zn_modules.txt */
};

struct zn_plan {
  uint32_t magic;
  uint32_t version;
  uint32_t module_count;
  uint32_t flags;          /* INFO: reserved */
  struct zn_module_slot modules[ZN_MAX_MODULES];
  /* INFO: Set to 1 by the loader while a module callback runs under its crash guard, so the
             injector forwards a fault signal to the target instead of failing the call. */
  volatile uint32_t guard_active;
};

#endif /* ZN_LOADER_ABI_H */
