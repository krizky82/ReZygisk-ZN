#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "zn_target.h"

static int failures = 0;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %d: %s\n", __LINE__, #c); failures++; } } while (0)

/* RULE-020 (agreed subset): shared fixture read by this test and by the Rust test in
   zygiskd-rs/src/zn_handlers.rs. The C verdict for a line is what inject_zn.c parse_zn_line +
   the zn_lib_path_ok check on the last token produce. */
static void unescape(const char *in, size_t n, char *out, size_t cap) {
  size_t o = 0;
  for (size_t i = 0; i < n && o + 1 < cap; i++) {
    if (in[i] == '\\' && i + 1 < n) {
      char c = in[i + 1];
      if (c == 't') { out[o++] = '\t'; i++; continue; }
      if (c == 'n') { out[o++] = '\n'; i++; continue; }
      if (c == 'r') { out[o++] = '\r'; i++; continue; }
    }
    out[o++] = in[i];
  }
  out[o] = '\0';
}

/* Returns 0 invalid, 1 name, 2 path; fills value. Goes through the production parser. */
static int c_verdict(const char *line, char *value, size_t value_size) {
  struct zn_rule r;
  if (zn_parse_rule(line, &r) != ZN_RULE_OK) return 0;

  snprintf(value, value_size, "%s", r.value);

  return r.by_name ? 1 : 2;
}

static int run_fixture(const char *path) {
  FILE *f = fopen(path, "re");
  if (f == NULL) {
    fprintf(stderr, "FAIL: fixture %s not readable (a comparison that cannot run is a failure)\n", path);
    return -1;
  }

  int executed = 0, divergent = 0;
  bool in_divergent = false;
  char raw[2048];
  while (fgets(raw, sizeof(raw), f)) {
    size_t n = strlen(raw);
    while (n && (raw[n - 1] == '\n' || raw[n - 1] == '\r')) raw[--n] = '\0';
    if (n == 0) continue;
    if (raw[0] == '#') {
      if (strncmp(raw, "# DIVERGENT", 11) == 0) in_divergent = true;

      continue;
    }

    char *s1 = strstr(raw, " | ");
    char *s2 = s1 ? strstr(s1 + 3, " | ") : NULL;
    if (!s2) { fprintf(stderr, "FAIL: malformed fixture line: %s\n", raw); failures++; continue; }
    char *s3 = strstr(s2 + 3, " | ");
    *s1 = '\0'; *s2 = '\0';
    if (s3) *s3 = '\0';
    const char *kind = s1 + 3;
    const char *want = s2 + 3;

    char input[1024];
    unescape(raw, strlen(raw), input, sizeof(input));

    char value[256] = { 0 };
    int got = c_verdict(input, value, sizeof(value));
    const char *got_kind = got == 1 ? "name" : got == 2 ? "path" : "invalid";
    const char *got_val = got ? value : "-";

    if (strcmp(kind, got_kind) != 0 || strcmp(want, got_val) != 0) {
      fprintf(stderr, "FAIL fixture [%s]: expected %s/%s got %s/%s\n", raw, kind, want, got_kind, got_val);
      failures++;
    }
    if (in_divergent) divergent++;
    executed++;
  }
  fclose(f);

  printf("equivalence cases executed: %d (C side; %d divergent)\n", executed, divergent);
  if (executed < 20) { fprintf(stderr, "FAIL: only %d fixture cases executed\n", executed); return -1; }

  return 0;
}

int main(int argc, char **argv) {
  bool by_name = false;
  char value[256] = { 0 };

  CHECK(zn_parse_declaration("name=adbd companion lib/libfoo.so\n", &by_name, value, sizeof(value)));
  CHECK(by_name && strcmp(value, "adbd") == 0);

  CHECK(zn_parse_declaration("  path=/system/bin/surfaceflinger lib/arm64-v8a/libx.so", &by_name, value, sizeof(value)));
  CHECK(!by_name && strcmp(value, "/system/bin/surfaceflinger") == 0);

  CHECK(!zn_parse_declaration("name=adbd", &by_name, value, sizeof(value)));
  CHECK(!zn_parse_declaration("name=adbd   \n", &by_name, value, sizeof(value)));
  CHECK(!zn_parse_declaration("name=/system/bin/adbd lib.so", &by_name, value, sizeof(value)));
  CHECK(!zn_parse_declaration("path=relative lib.so", &by_name, value, sizeof(value)));
  CHECK(!zn_parse_declaration("name= lib.so", &by_name, value, sizeof(value)));
  CHECK(!zn_parse_declaration("exe=adbd lib.so", &by_name, value, sizeof(value)));
  CHECK(!zn_parse_declaration("# comment", &by_name, value, sizeof(value)));
  CHECK(!zn_parse_declaration("", &by_name, value, sizeof(value)));

  CHECK(zn_target_matches(true, "adbd", "/apex/com.android.adbd/bin/adbd"));
  CHECK(!zn_target_matches(true, "adbd", "/system/bin/adbd2"));
  CHECK(zn_target_matches(false, "/system/bin/vold", "/system/bin/vold"));
  CHECK(!zn_target_matches(false, "/system/bin/vold", "/vendor/bin/vold"));

  const char *fixture = argc > 1 ? argv[1] : "tests/fixtures/zn_modules_cases.txt";
  if (run_fixture(fixture) != 0) failures++;

  printf(failures ? "FAILED %d\n" : "ALL PASSED\n", failures);
  return failures != 0;
}
