#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "zn_target.h"

static int failures = 0;
static int executed = 0;
#define CHECK(c) do { executed++; if (!(c)) { fprintf(stderr, "FAIL %d: %s\n", __LINE__, #c); failures++; } } while (0)

static char root[PATH_MAX];

static void put(const char *rel, const char *text) {
  char path[PATH_MAX];
  snprintf(path, sizeof(path), "%s/%s", root, rel);
  for (char *p = strchr(path + strlen(root) + 1, '/'); p; p = strchr(p + 1, '/')) {
    *p = '\0';
    mkdir(path, 0755);
    *p = '/';
  }
  FILE *f = fopen(path, "w");
  if (f) { fputs(text, f); fclose(f); }
}

struct seen { int n; char ids[16][128]; bool stop_after; };

static bool cb(const char *id, const char *dir, const struct zn_rule *r, void *vctx) {
  (void)dir; (void)r;
  struct seen *s = vctx;
  if (s->n < 16) snprintf(s->ids[s->n], sizeof(s->ids[0]), "%s", id);
  s->n++;
  return !s->stop_after;
}

static bool saw(const struct seen *s, const char *id) {
  for (int i = 0; i < s->n && i < 16; i++) if (strcmp(s->ids[i], id) == 0) return true;
  return false;
}

static void scan(struct seen *s) {
  memset(s, 0, sizeof(*s));
  zn_scan_rules(root, cb, s);
}

/* RULE-021: module selection */
static void selection(void) {
  put("good/zn_modules.txt", "# comment\nname=adbd companion lib/a.so\npath=/system/bin/x lib/b.so\n");
  put("good/lib/a.so", "x");
  put("off/zn_modules.txt", "name=adbd lib/a.so\n");
  put("off/disable", "");
  put("gone/zn_modules.txt", "name=adbd lib/a.so\n");
  put("gone/remove", "");
  put(".hidden/zn_modules.txt", "name=adbd lib/a.so\n");
  put("rezygisk-zn/zn_modules.txt", "name=adbd lib/a.so\n");
  put("zygisknextsu/zn_modules.txt", "name=adbd lib/a.so\n");
  put("rezygisk/zn_modules.txt", "name=adbd lib/a.so\n");
  put("nolib/zn_modules.txt", "name=adbd /abs/lib.so\nname=adbd a/../b.so\nname=adbd\nbad line\n");

  struct seen s;
  scan(&s);
  CHECK(s.n == 2);                 /* both valid rules of "good" */
  CHECK(saw(&s, "good"));
  CHECK(!saw(&s, "off"));
  CHECK(!saw(&s, "gone"));
  CHECK(!saw(&s, ".hidden"));
  CHECK(!saw(&s, "rezygisk-zn"));
  CHECK(!saw(&s, "zygisknextsu"));
  CHECK(!saw(&s, "rezygisk"));
  CHECK(!saw(&s, "nolib"));        /* every library path rejected */

  /* Callback can stop the scan. */
  memset(&s, 0, sizeof(s));
  s.stop_after = true;
  zn_scan_rules(root, cb, &s);
  CHECK(s.n == 1);

  /* Global off switch. */
  put("rezygisk-zn/znnext_disabled", "");
  scan(&s);
  CHECK(s.n == 0);
  char flag[PATH_MAX];
  snprintf(flag, sizeof(flag), "%s/rezygisk-zn/znnext_disabled", root);
  unlink(flag);
  scan(&s);
  CHECK(s.n == 2);
}

/* RULE-021: ids of 64 or more characters are rejected, not truncated. */
static void id_length(void) {
  char id63[64], id64[65], id65[66];
  memset(id63, 'a', 63); id63[63] = '\0';
  memset(id64, 'b', 64); id64[64] = '\0';
  memset(id65, 'c', 65); id65[65] = '\0';
  char rel[PATH_MAX];
  const char *ids[3] = { id63, id64, id65 };
  for (int i = 0; i < 3; i++) {
    snprintf(rel, sizeof(rel), "%s/zn_modules.txt", ids[i]);
    put(rel, "name=zzz lib/a.so\n");
  }
  struct seen s;
  scan(&s);
  CHECK(saw(&s, id63));            /* 63 characters fit (ZN_ID_MAX includes the NUL) */
  CHECK(!saw(&s, id64));
  CHECK(!saw(&s, id65));
}

/* RULE-020: library opened inside the module directory only. */
static void beneath(void) {
  put("lm/lib/real.so", "ELF");
  put("lm/zn_modules.txt", "name=zz lib/real.so\n");
  put("outside/secret.so", "SECRET");
  char p[PATH_MAX], target[PATH_MAX];
  snprintf(p, sizeof(p), "%s/lm", root);

  int fd = zn_open_beneath(p, "lib/real.so");
  CHECK(fd >= 0);
  if (fd >= 0) close(fd);

  snprintf(target, sizeof(target), "%s/lm/lib/link.so", root);
  CHECK(symlink("real.so", target) == 0);                  /* in-tree link: allowed */
  fd = zn_open_beneath(p, "lib/link.so");
  CHECK(fd >= 0);
  if (fd >= 0) close(fd);

  snprintf(target, sizeof(target), "%s/lm/lib/escape.so", root);
  char dest[PATH_MAX];
  snprintf(dest, sizeof(dest), "%s/outside/secret.so", root);
  CHECK(symlink(dest, target) == 0);                       /* escaping link: refused */
  CHECK(zn_open_beneath(p, "lib/escape.so") == -1);

  snprintf(target, sizeof(target), "%s/lm/lib/updir.so", root);
  CHECK(symlink("../../outside/secret.so", target) == 0);  /* relative escape: refused */
  CHECK(zn_open_beneath(p, "lib/updir.so") == -1);

  CHECK(zn_open_beneath(p, "../outside/secret.so") == -1); /* ".." in the path */
  CHECK(zn_open_beneath(p, dest) == -1);                   /* absolute path */
  CHECK(zn_open_beneath(p, "lib/missing.so") == -1);

  /* A zn_modules.txt that links out of the module is not read. */
  put("lk/placeholder", "");
  snprintf(target, sizeof(target), "%s/lk/zn_modules.txt", root);
  snprintf(dest, sizeof(dest), "%s/lm/zn_modules.txt", root);
  CHECK(symlink("../outside/rules.txt", target) == 0);
  put("outside/rules.txt", "name=zz lib/a.so\n");
  struct seen s;
  scan(&s);
  CHECK(!saw(&s, "lk"));
}

/* RULE-021: the test hook works only because this binary is built with -DZN_TEST_HOOKS. */
static void hooks(void) {
  setenv("ZN_MODULES_DIR_OVERRIDE", "/tmp/override", 1);
  CHECK(strcmp(zn_modules_dir(), "/tmp/override") == 0);
  unsetenv("ZN_MODULES_DIR_OVERRIDE");
  CHECK(strcmp(zn_modules_dir(), "/data/adb/modules") == 0);
}

int main(void) {
  const char *tmp = getenv("TMPDIR");
  snprintf(root, sizeof(root), "%s/zn-scan-test.%d", tmp ? tmp : "/tmp", (int)getpid());
  mkdir(root, 0755);

  selection();
  id_length();
  beneath();
  hooks();

  char cmd[PATH_MAX + 16];
  snprintf(cmd, sizeof(cmd), "rm -rf '%s'", root);
  if (system(cmd) != 0) fprintf(stderr, "warning: cleanup of %s failed\n", root);

  printf("zn scan cases executed: %d\n", executed);
  if (executed < 25) {
    fprintf(stderr, "too few cases executed (%d)\n", executed);
    return 1;
  }
  printf(failures ? "FAILED %d\n" : "ALL PASSED\n", failures);
  return failures != 0;
}
