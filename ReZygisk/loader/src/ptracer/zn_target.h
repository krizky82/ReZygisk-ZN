#ifndef ZN_TARGET_H
#define ZN_TARGET_H

#include <stdbool.h>
#include <stddef.h>

bool zn_parse_declaration(const char *line, bool *by_name, char *value, size_t value_size);

bool zn_target_matches(bool by_name, const char *value, const char *program);

/* Library tokens in zn_modules.txt are relative to the module dir, with no "..". */
bool zn_lib_path_ok(const char *rel);

/* ---- Full rule and module scan (single implementation; host-tested) ---- */

#include <limits.h>

#include "zn_loader_abi.h"

struct zn_rule {
  bool by_name;
  char value[PATH_MAX];       /* target basename (by_name) or absolute path */
  char lib_rel[ZN_LIB_REL_MAX]; /* library, relative to the module dir */
  bool companion;             /* a "companion" token sits between the target and the library */
};

enum zn_parse_result {
  ZN_RULE_OK = 0,
  ZN_RULE_NONE,     /* blank, comment, or not a valid "name=/path=" declaration */
  ZN_RULE_BAD_LIB,  /* valid declaration, but the library path is unusable (absolute, "..", too long) */
};

/* Parse one zn_modules.txt line: "name=<basename>|path=<abs> [companion ...] <library>". The
   library is the last token (at most 32 tokens are read). */
enum zn_parse_result zn_parse_rule(const char *line, struct zn_rule *out);

/* Called for every valid rule of every enabled module. `module_dir` is "<modules_dir>/<id>".
   Return false to stop the scan. */
typedef bool (*zn_rule_cb)(const char *id, const char *module_dir, const struct zn_rule *rule, void *ctx);

/* Walk `modules_dir`: honours rezygisk-zn/znnext_disabled, skips dot names, the module's own
   directories and modules with `disable` or `remove`; ids of ZN_ID_MAX or more characters are
   rejected (logged) instead of truncated. zn_modules.txt is opened without following symlinks
   out of the module directory. Returns the number of rules passed to `cb`. */
size_t zn_scan_rules(const char *modules_dir, zn_rule_cb cb, void *ctx);

/* Open `rel` inside `module_dir` such that the result cannot lie outside it (openat2
   RESOLVE_BENEATH: in-tree symlinks work, escaping ones and ".." fail). Returns an fd or -1; never
   falls back to an unchecked open. */
int zn_open_beneath(const char *module_dir, const char *rel);

/* Directory scanned for modules. With -DZN_TEST_HOOKS the environment variable
   ZN_MODULES_DIR_OVERRIDE may replace it; production builds ignore the environment. */
const char *zn_modules_dir(void);

#endif /* ZN_TARGET_H */
