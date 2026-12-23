#ifndef INJECT_ZN_H
#define INJECT_ZN_H

#include <stdbool.h>
#include <stddef.h>

/* INFO: Native Zygisk Next injection. Scans /data/adb/modules for ZN
           declarations matching `program`, maps the ReZygisk ZN loader into the
           already-stopped target `pid`, pumps each matching module library into
           the target as a memfd, and invokes the loader's entry with the plan.

         `loader_path` is the absolute path of libzygisk_zn.so.
         Returns true on success (target left stopped at its real entry). */
bool inject_zn_on_main(int pid, const char *loader_path, const char *program);

/* INFO: True if any enabled ZN module declares `program` as a target. */
bool zn_has_target(const char *program);

#endif /* INJECT_ZN_H */
