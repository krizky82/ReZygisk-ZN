/* Built WITHOUT -DZN_TEST_HOOKS, like a release build: the environment must be ignored. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "zn_target.h"

int main(void) {
  setenv("ZN_MODULES_DIR_OVERRIDE", "/tmp/override", 1);
  if (strcmp(zn_modules_dir(), "/data/adb/modules") != 0) {
    fprintf(stderr, "FAIL: ZN_MODULES_DIR_OVERRIDE honoured in a build without ZN_TEST_HOOKS\n");
    return 1;
  }
  printf("hooks-off cases executed: 1\nALL PASSED\n");
  return 0;
}
