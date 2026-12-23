#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "logging.h"
#include "zn_paths.h"

#include "zn_target.h"

/* INFO: Mirrors ZNNext's zn_modules.txt grammar so both sides agree on targets:
           "name=<basename>|path=<absolute path> [flags...] <library>" */
bool zn_parse_declaration(const char *line, bool *by_name, char *value, size_t value_size) {
  const char *p = line;
  while (*p && isspace((unsigned char)*p)) p++;

  const char *first = p;
  while (*p && !isspace((unsigned char)*p)) p++;
  size_t first_len = (size_t)(p - first);

  bool has_more = false;
  for (const char *q = p; *q; q++) {
    if (!isspace((unsigned char)*q)) {
      has_more = true;

      break;
    }
  }
  if (!has_more) return false;

  const char *eq = memchr(first, '=', first_len);
  if (eq == NULL) return false;

  size_t kind_len = (size_t)(eq - first);
  const char *val = eq + 1;
  size_t val_len = first_len - kind_len - 1;
  if (val_len == 0 || val_len >= value_size) return false;

  if (kind_len == 4 && strncmp(first, "name", 4) == 0) {
    if (memchr(val, '/', val_len) != NULL) return false;

    *by_name = true;
  } else if (kind_len == 4 && strncmp(first, "path", 4) == 0) {
    if (val[0] != '/') return false;

    *by_name = false;
  } else {
    return false;
  }

  memcpy(value, val, val_len);
  value[val_len] = '\0';

  return true;
}

bool zn_target_matches(bool by_name, const char *value, const char *program) {
  if (!by_name) return strcmp(value, program) == 0;

  const char *slash = strrchr(program, '/');

  return strcmp(value, slash ? slash + 1 : program) == 0;
}

bool zn_lib_path_ok(const char *rel) {
  if (rel == NULL || rel[0] == '\0' || rel[0] == '/') return false;

  const char *p = rel;
  while (*p) {
    const char *slash = strchr(p, '/');
    size_t len = slash ? (size_t)(slash - p) : strlen(p);
    if (len == 2 && p[0] == '.' && p[1] == '.') return false;
    if (!slash) break;
    p = slash + 1;
  }

  return true;
}

enum zn_parse_result zn_parse_rule(const char *line, struct zn_rule *out) {
  char buf[PATH_MAX * 2];
  snprintf(buf, sizeof(buf), "%s", line);

  size_t len = strlen(buf);
  while (len && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) buf[--len] = '\0';

  char *tokens[32];
  size_t ntok = 0;
  char *save = NULL;
  for (char *t = strtok_r(buf, " \t", &save); t && ntok < 32; t = strtok_r(NULL, " \t", &save))
    tokens[ntok++] = t;

  if (ntok < 2) return ZN_RULE_NONE;

  /* The key is validated against the whole original line: zn_parse_declaration needs a token
     after it. */
  if (!zn_parse_declaration(line, &out->by_name, out->value, sizeof(out->value))) return ZN_RULE_NONE;

  const char *lib = tokens[ntok - 1];
  if (!zn_lib_path_ok(lib) || strlen(lib) >= sizeof(out->lib_rel)) return ZN_RULE_BAD_LIB;
  snprintf(out->lib_rel, sizeof(out->lib_rel), "%s", lib);

  out->companion = false;
  for (size_t i = 1; i + 1 < ntok; i++) {
    if (strcmp(tokens[i], "companion") == 0) out->companion = true;
  }

  return ZN_RULE_OK;
}

#ifndef SYS_openat2
  #define SYS_openat2 437
#endif

struct zn_open_how {
  uint64_t flags;
  uint64_t mode;
  uint64_t resolve;
};
#define ZN_RESOLVE_BENEATH 0x08

int zn_open_beneath(const char *module_dir, const char *rel) {
  int dirfd = open(module_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dirfd < 0) return -1;

  struct zn_open_how how = { .flags = O_RDONLY | O_CLOEXEC, .mode = 0, .resolve = ZN_RESOLVE_BENEATH };
  long fd = syscall(SYS_openat2, dirfd, rel, &how, sizeof(how));
  int saved = errno;
  close(dirfd);
  errno = saved;

  return (int)fd;
}

const char *zn_modules_dir(void) {
#ifdef ZN_TEST_HOOKS
  const char *override = getenv("ZN_MODULES_DIR_OVERRIDE");
  if (override) return override;
#endif

  return "/data/adb/modules";
}

size_t zn_scan_rules(const char *modules_dir, zn_rule_cb cb, void *ctx) {
  char off_flag[PATH_MAX];
  snprintf(off_flag, sizeof(off_flag), "%s/" ZN_MODULE_ID "/znnext_disabled", modules_dir);
  if (access(off_flag, F_OK) == 0) return 0;

  DIR *dir = opendir(modules_dir);
  if (!dir) return 0;

  size_t delivered = 0;
  bool stop = false;
  struct dirent *ent;
  while (!stop && (ent = readdir(dir))) {
    if (ent->d_name[0] == '.') continue;
    if (strcmp(ent->d_name, "zygisknextsu") == 0 ||
        strcmp(ent->d_name, ZN_MODULE_ID) == 0 ||
        strcmp(ent->d_name, "rezygisk") == 0) continue;

    if (strlen(ent->d_name) >= ZN_ID_MAX) {
      LOGW("zn-scan: module id too long (%d or more characters), skipped: %.*s...",
           ZN_ID_MAX, 32, ent->d_name);

      continue;
    }

    char module_path[PATH_MAX];
    char flag[PATH_MAX];
    snprintf(module_path, sizeof(module_path), "%s/%s", modules_dir, ent->d_name);

    snprintf(flag, sizeof(flag), "%s/disable", module_path);
    if (access(flag, F_OK) == 0) continue;

    snprintf(flag, sizeof(flag), "%s/remove", module_path);
    if (access(flag, F_OK) == 0) continue;

    int rfd = zn_open_beneath(module_path, "zn_modules.txt");
    if (rfd < 0) continue;

    FILE *f = fdopen(rfd, "re");
    if (!f) {
      close(rfd);

      continue;
    }

    char line[PATH_MAX * 2];
    while (fgets(line, sizeof(line), f)) {
      struct zn_rule rule;
      enum zn_parse_result r = zn_parse_rule(line, &rule);
      if (r == ZN_RULE_BAD_LIB) {
        LOGW("zn-scan: module '%s' library path rejected", ent->d_name);

        continue;
      }
      if (r != ZN_RULE_OK) continue;

      delivered++;
      if (!cb(ent->d_name, module_path, &rule, ctx)) {
        stop = true;

        break;
      }
    }

    fclose(f);
  }

  closedir(dir);

  return delivered;
}
