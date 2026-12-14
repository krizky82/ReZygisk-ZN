/* Throwaway on-device self-test for the ReZygisk ZN loader. Injected into a harmless
   on-demand service (heapprofd). Exercises inlineHook/inlineUnhook (short + long
   form, blr entry through a BTI-guarded page), pltHook + its unhook convention,
   symbolLookup size, and concurrent companion connections. Results go to logcat
   tag "zn-selftest". Leaves every hook removed. */
#define _GNU_SOURCE
#include <android/log.h>
#include <dlfcn.h>
#include <pthread.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "zygisk_next_api.h"

#define LOG(...) __android_log_print(ANDROID_LOG_INFO, "zn-selftest", __VA_ARGS__)

static int g_fail, g_pass;
#define CHECK(c) do { if (c) g_pass++; else { g_fail++; LOG("FAIL line %d: %s", __LINE__, #c); } } while (0)

/* ---- targets living in this very library ---- */
__attribute__((noinline, visibility("default"))) int st_tiny(void) { asm volatile(""); return 7; }

__attribute__((noinline, visibility("default"))) int st_big(int x) {
  static const char *const msg = "zn-selftest-big";
  volatile size_t n = strlen(msg);
  int r = x + (int)n;
  asm volatile("" ::: "memory");
  return r + 1;
}

__attribute__((noinline, visibility("default"))) long st_ppid(void) {
  long r = (long)getppid();
  asm volatile("" ::: "memory");
  return r;
}

static int (*volatile vp_big)(int) = st_big;      /* call via BLR, not BL */
static int (*volatile vp_tiny)(void) = st_tiny;

static int (*orig_big)(int);
static int (*orig_tiny)(void);
static pid_t (*orig_getppid)(void);

static int repl_big(int x) { return orig_big(x) + 1000; }
static int repl_tiny(void) { return 77; }
static pid_t repl_getppid(void) { return 4242; }

static void *g_handle;
static const struct ZygiskNextAPI *g_api;

static void test_symbols(void) {
  struct ZnSymbolResolver *r = g_api->newSymbolResolver("libc.so", NULL);
  CHECK(r != NULL);
  if (!r) return;
  size_t size = 0;
  void *a = g_api->symbolLookup(r, "getppid", false, &size);
  CHECK(a != NULL);
  CHECK(size > 0);
  LOG("symbolLookup getppid=%p size=%zu", a, size);
  g_api->freeSymbolResolver(r);
}

static void test_inline(void) {
  int base_big = st_big(5), base_tiny = st_tiny();
  CHECK(base_tiny == 7);
  CHECK(vp_big(5) == base_big);

  /* long form, entered through BLR (needs the bti landing pad on a guarded page) */
  CHECK(g_api->inlineHook((void *)st_big, (void *)repl_big, (void **)&orig_big) == ZN_SUCCESS);
  CHECK(vp_big(5) == base_big + 1000);
  CHECK(st_big(5) == base_big + 1000);
  CHECK(g_api->inlineHook((void *)st_big, (void *)repl_big, (void **)&orig_big) != ZN_SUCCESS); /* double hook */
  CHECK(g_api->inlineUnhook((void *)st_big) == ZN_SUCCESS);
  CHECK(vp_big(5) == base_big);

  /* short function: only the 8-byte form fits */
  int rc = g_api->inlineHook((void *)st_tiny, (void *)repl_tiny, (void **)&orig_tiny);
  LOG("inlineHook(st_tiny) rc=%d", rc);
  CHECK(rc == ZN_SUCCESS);
  if (rc == ZN_SUCCESS) {
    CHECK(vp_tiny() == 77);
    CHECK(orig_tiny() == 7);
    CHECK(g_api->inlineUnhook((void *)st_tiny) == ZN_SUCCESS);
  }
  CHECK(vp_tiny() == 7);

  /* long form: replacement far away (libc abs, >128 MiB when libs are spread) entered via BLR */
  {
    void *far_fn = dlsym(RTLD_DEFAULT, "abs");
    CHECK(far_fn != NULL);
    int d = (int)(((long)far_fn - (long)(void *)st_big) >> 20);
    LOG("far replacement distance ~%d MiB", d);
    if (far_fn) {
      CHECK(g_api->inlineHook((void *)st_big, far_fn, (void **)&orig_big) == ZN_SUCCESS);
      CHECK(vp_big(-5) == 5);                 /* abs(-5) through the guarded landing pad */
      CHECK(orig_big(5) == base_big);         /* trampoline runs the relocated original */
      CHECK(g_api->inlineUnhook((void *)st_big) == ZN_SUCCESS);
      CHECK(vp_big(5) == base_big);
    }
  }

  CHECK(g_api->inlineHook(NULL, (void *)repl_tiny, NULL) != ZN_SUCCESS);
  CHECK(g_api->inlineUnhook((void *)st_big) != ZN_SUCCESS); /* already unhooked */
}

static void test_plt(void) {
  Dl_info info;
  CHECK(dladdr((void *)st_ppid, &info) != 0);
  void *base = info.dli_fbase;
  long before = st_ppid();

  int rc = g_api->pltHook(base, "getppid", (void *)repl_getppid, (void **)&orig_getppid);
  LOG("pltHook rc=%d orig=%p", rc, (void *)orig_getppid);
  CHECK(rc == ZN_SUCCESS);
  if (rc != ZN_SUCCESS) return;
  CHECK(st_ppid() == 4242);
  CHECK(orig_getppid != NULL);

  /* documented unhook: call again with hook_handler = original */
  CHECK(g_api->pltHook(base, "getppid", (void *)orig_getppid, NULL) == ZN_SUCCESS);
  CHECK(st_ppid() == before);
  CHECK(g_api->pltHook(base, "getppid", (void *)orig_getppid, NULL) != ZN_SUCCESS || st_ppid() == before);
}

#define NCLIENTS 8
static int g_cfail;

static void *client(void *arg) {
  int v = (int)(long)arg;
  int fd = g_api->connectCompanion(g_handle);
  if (fd < 0) { __atomic_fetch_add(&g_cfail, 1, __ATOMIC_RELAXED); return NULL; }
  struct timeval tv = { 15, 0 };
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  int out = 0;
  if (write(fd, &v, sizeof(v)) != sizeof(v) || read(fd, &out, sizeof(out)) != sizeof(out) || out != v + 1)
    __atomic_fetch_add(&g_cfail, 1, __ATOMIC_RELAXED);
  close(fd);
  return NULL;
}

static void test_companion(void) {
  pthread_t th[NCLIENTS];
  struct timespec a, b;
  clock_gettime(CLOCK_MONOTONIC, &a);
  for (long i = 0; i < NCLIENTS; i++) pthread_create(&th[i], NULL, client, (void *)(i * 10));
  for (int i = 0; i < NCLIENTS; i++) pthread_join(th[i], NULL);
  clock_gettime(CLOCK_MONOTONIC, &b);
  long ms = (b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000;
  LOG("companion: %d clients, %ld ms, %d failed", NCLIENTS, ms, g_cfail);
  CHECK(g_cfail == 0);
  /* each client holds the companion for 1 s: serial service would take >= 8 s */
  CHECK(ms < 4000);
}

static void on_loaded(void *handle, const struct ZygiskNextAPI *api) {
  g_handle = handle;
  g_api = api;
  LOG("loaded in pid %d", getpid());

  test_symbols();
  test_inline();
  test_plt();
  test_companion();

  LOG("RESULT %s pass=%d fail=%d", g_fail ? "FAIL" : "PASS", g_pass, g_fail);
}

__attribute__((visibility("default"))) struct ZygiskNextModule zn_module = {
  .target_api_version = ZYGISK_NEXT_API_VERSION,
  .onModuleLoaded = on_loaded,
};

/* ---- companion side ---- */
static void comp_loaded(void) { LOG("companion loaded pid %d", getpid()); }

static void comp_connected(int fd) {
  int v = 0;
  if (read(fd, &v, sizeof(v)) != sizeof(v)) return;
  sleep(1);
  v += 1;
  (void)!write(fd, &v, sizeof(v));
}

__attribute__((visibility("default"))) struct ZygiskNextCompanionModule zn_companion_module = {
  .target_api_version = ZYGISK_NEXT_API_VERSION,
  .onCompanionLoaded = comp_loaded,
  .onModuleConnected = comp_connected,
};
