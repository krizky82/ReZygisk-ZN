#ifndef ZN_PATHS_H
#define ZN_PATHS_H

/* The module's rebranded locations: the single definition for C code (Rust has
   zygiskd-rs/src/paths.rs). combined/build.py refuses to pack anything that still contains the
   upstream /data/adb/rezygisk paths. */
#define ZN_MODULE_ID    "rezygisk-zn"
#define ZN_STATE_DIR    "/data/adb/" ZN_MODULE_ID
#define ZN_MODULE_DIR   "/data/adb/modules/" ZN_MODULE_ID

#endif /* ZN_PATHS_H */
