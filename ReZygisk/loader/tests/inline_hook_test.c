#define LOG_TAG "ih-test"
#include "../src/injector/inline_hook.c"

#include <stdio.h>
#include <sys/mman.h>

static int failures = 0;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %d: %s\n", __LINE__, #c); failures++; } } while (0)

static uint32_t enc_adr(int64_t imm, bool page, unsigned reg) {
  uint64_t u = (uint64_t)imm & 0x1fffff;
  uint32_t immlo = (uint32_t)(u & 3);
  uint32_t immhi = (uint32_t)((u >> 2) & 0x7ffff);
  return ((page ? 1u : 0u) << 31) | (immlo << 29) | 0x10000000u | (immhi << 5) | reg;
}

static int64_t dec_adr(uint32_t w, uintptr_t pc, bool *page, unsigned *reg) {
  bool pg = ((w >> 31) & 1) != 0;
  int64_t imm = sign_extend(((uint64_t)((w >> 5) & 0x7ffff) << 2) | ((w >> 29) & 3), 21);
  *page = pg;
  *reg = w & 0x1f;
  return pg ? (int64_t)((pc & ~0xfffULL) + ((uint64_t)imm << 12)) : (int64_t)pc + imm;
}

static uint32_t enc_imm19(uint32_t base, int64_t imm) {
  return (base & 0xff00001fu) | (((uint64_t)imm & 0x7ffff) << 5);
}

static int64_t dec_imm19(uint32_t w, uintptr_t pc) {
  return (int64_t)pc + (sign_extend((w >> 5) & 0x7ffff, 19) << 2);
}

static int64_t dec_imm14(uint32_t w, uintptr_t pc) {
  return (int64_t)pc + (sign_extend((w >> 5) & 0x3fff, 14) << 2);
}

static uint32_t enc_imm26(uint32_t base, int64_t imm) {
  return (base & 0xfc000000u) | ((uint64_t)imm & 0x3ffffff);
}

static int64_t dec_imm26(uint32_t w, uintptr_t pc) {
  return (int64_t)pc + (sign_extend(w & 0x3ffffff, 26) << 2);
}

/* ---- live tests: build tiny functions in an rwx buffer and execute them ---- */
#define RET_INSN 0xD65F03C0u
#define MOVW(r, v) (0x52800000u | ((uint32_t)(v) << 5) | (r))

typedef int (*fn_i_i)(int);
typedef long (*fn_l_v)(void);

static uint32_t *new_code(void) {
  void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (m == MAP_FAILED) { perror("mmap rwx"); return NULL; }
  return (uint32_t *)m;
}

static void sync_code(void *p) { __builtin___clear_cache((char *)p, (char *)p + 4096); }

static int (*g_orig)(int);
static int repl_plus_100(int x) { return g_orig(x) + 100; }

static void test_expand(void) {
  uint32_t *dst = new_code();
  uint32_t *tgt = new_code();
  if (!dst || !tgt) { failures++; return; }

  /* target function: returns 42 */
  tgt[0] = MOVW(0, 42);
  tgt[1] = RET_INSN;
  sync_code(tgt);

  /* cbz w0, +8 expanded as if it lived at tgt-8 */
  size_t n = expand_insn(0x34000040u, (uintptr_t)tgt - 8, dst);
  CHECK(n == 5);
  dst[n] = MOVW(0, 99);
  dst[n + 1] = RET_INSN;
  sync_code(dst);
  CHECK(((fn_i_i)dst)(0) == 42);   /* taken */
  CHECK(((fn_i_i)dst)(1) == 99);   /* not taken */

  /* tbz w0, #0, +8 */
  n = expand_insn(0x36000040u, (uintptr_t)tgt - 8, dst);
  CHECK(n == 5);
  dst[n] = MOVW(0, 99);
  dst[n + 1] = RET_INSN;
  sync_code(dst);
  CHECK(((fn_i_i)dst)(2) == 42);   /* bit0 clear -> taken */
  CHECK(((fn_i_i)dst)(1) == 99);

  /* b +8 */
  n = expand_insn(0x14000002u, (uintptr_t)tgt - 8, dst);
  CHECK(n == 4);
  sync_code(dst);
  CHECK(((fn_i_i)dst)(7) == 42);

  /* ldr w0, +8 from a data word */
  uint32_t *data = tgt + 16;
  data[0] = 0x1234;
  n = expand_insn(0x18000040u, (uintptr_t)data - 8, dst);
  CHECK(n == 5);
  dst[n] = RET_INSN;
  sync_code(dst);
  CHECK(((fn_i_i)dst)(0) == 0x1234);

  /* adr x0, +8 */
  n = expand_insn(0x10000040u, (uintptr_t)data - 8, dst);
  CHECK(n == 4);
  dst[n] = RET_INSN;
  sync_code(dst);
  CHECK(((fn_l_v)dst)() == (long)(uintptr_t)data);
}

static void test_hook_live(void) {
  /* long function with an LDR literal inside the stolen window */
  uint32_t *f = new_code();
  if (!f) { failures++; return; }
  f[0] = MOVW(0, 5);
  f[1] = 0x18000000u | (((0x40 - 4) / 4) << 5) | 2;  /* ldr w2, [pc + 0x3c] */
  f[2] = 0x0B020000u;                                  /* add w0,w0,w2 */
  f[3] = 0xD503201Fu;
  f[4] = 0xD503201Fu;
  f[5] = RET_INSN;
  f[0x40 / 4] = 7;
  sync_code(f);

  typedef int (*fn_v)(void);
  CHECK(((fn_v)f)() == 12);

  g_orig = NULL;
  CHECK(ih_hook(f, (void *)repl_plus_100, (void **)&g_orig));
  CHECK(g_orig != NULL);
  CHECK(((fn_v)f)() == 112);
  CHECK(ih_unhook(f));
  CHECK(((fn_v)f)() == 12);

  /* BTI + paciasp-style prologue must keep a landing pad at the entry */
  uint32_t *g = new_code();
  if (!g) { failures++; return; }
  g[0] = 0xD503245Fu;  /* bti c */
  g[1] = MOVW(0, 3);
  g[2] = 0xD503201Fu; g[3] = 0xD503201Fu; g[4] = 0xD503201Fu;
  g[5] = RET_INSN;
  sync_code(g);
  CHECK(ih_hook(g, (void *)repl_plus_100, (void **)&g_orig));
  CHECK(g[0] == 0xD50324DFu);   /* bti jc kept first */
  CHECK(((fn_v)g)() == 103);
  CHECK(ih_unhook(g));
  CHECK(g[0] == 0xD503245Fu);

  /* two-instruction function: must not clobber the guard word behind it */
  uint32_t *h = new_code();
  if (!h) { failures++; return; }
  h[0] = MOVW(0, 9);
  h[1] = RET_INSN;
  h[2] = 0xDEADBEEFu;
  h[3] = 0xDEADBEEFu;
  h[4] = 0xDEADBEEFu;
  sync_code(h);
  uintptr_t far_repl = (uintptr_t)repl_plus_100;
  int64_t dist = (int64_t)far_repl - (int64_t)(uintptr_t)h;
  bool near = dist > -(1LL << 27) && dist < (1LL << 27);
  bool ok = ih_hook(h, (void *)repl_plus_100, (void **)&g_orig);
  /* 2 insns: near-page relay lets even far replacements use the 2-word short form safely */
  CHECK(ok || !near);
  if (ok) {
    CHECK(h[2] == 0xDEADBEEFu && h[3] == 0xDEADBEEFu && h[4] == 0xDEADBEEFu);
    CHECK(((fn_v)h)() == 109);
    CHECK(ih_unhook(h));
  }
  CHECK(h[2] == 0xDEADBEEFu);

  /* short form with a nearby raw-code replacement */
  uint32_t *h2 = new_code();
  uint32_t *rp = new_code();
  if (!h2 || !rp) { failures++; return; }
  h2[0] = MOVW(0, 9); h2[1] = RET_INSN; h2[2] = 0xDEADBEEFu;
  rp[0] = MOVW(0, 77); rp[1] = RET_INSN;
  sync_code(h2); sync_code(rp);
  CHECK(ih_hook(h2, rp, (void **)&g_orig));
  CHECK(h2[2] == 0xDEADBEEFu);
  CHECK(((fn_v)h2)() == 77);
  CHECK(((fn_v)(void *)g_orig)() == 9);
  CHECK(ih_unhook(h2));
  CHECK(((fn_v)h2)() == 9);

  /* one-instruction function (a bare ret) cannot be hooked */
  uint32_t *r = new_code();
  if (!r) { failures++; return; }
  r[0] = RET_INSN; r[1] = 0xDEADBEEFu;
  sync_code(r);
  CHECK(!ih_hook(r, (void *)repl_plus_100, (void **)&g_orig));
  CHECK(r[1] == 0xDEADBEEFu);

  /* branch that lands inside the stolen window is declined */
  uint32_t *b = new_code();
  if (!b) { failures++; return; }
  b[0] = 0x34000000u | (1u << 5);   /* cbz w0, +4 -> inside the 2-word window */
  b[1] = 0xD503201Fu; b[2] = 0xD503201Fu; b[3] = 0xD503201Fu; b[4] = 0xD503201Fu; b[5] = RET_INSN;
  sync_code(b);
  CHECK(!ih_hook(b, (void *)repl_plus_100, (void **)&g_orig));

  /* 4-instruction function when every 1 MiB probe point is occupied:
     alloc_near_page must fall back to /proc/self/maps gap scan so the 2-word short patch works. */
  uint32_t *s4 = new_code();
  if (!s4) { failures++; return; }
  s4[0] = MOVW(0, 11);
  s4[1] = 0xD503201Fu;
  s4[2] = 0xD503201Fu;
  s4[3] = RET_INSN;
  s4[4] = 0xDEADBEEFu;
  sync_code(s4);

  size_t ps = page_sz();
  uintptr_t s4_base = (uintptr_t)s4 & ~(uintptr_t)(ps - 1);
  void *blockers[240];
  size_t nblock = 0;
  for (uintptr_t i = 1; i <= 120; i++) {
    uintptr_t off = i * 1024ULL * 1024ULL;
    uintptr_t cands[2] = { s4_base + off, s4_base > off ? s4_base - off : 0 };
    for (int k = 0; k < 2; k++) {
      if (cands[k] < 0x10000ULL) continue;
      void *blk = mmap((void *)cands[k], ps, PROT_NONE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
      if (blk == (void *)cands[k]) {
        blockers[nblock++] = blk;
      } else if (blk != MAP_FAILED) {
        munmap(blk, ps);
      }
    }
  }

  g_orig = NULL;
  CHECK(ih_hook(s4, (void *)repl_plus_100, (void **)&g_orig));
  CHECK(s4[4] == 0xDEADBEEFu);
  CHECK(((fn_v)s4)() == 111);
  CHECK(ih_unhook(s4));
  CHECK(((fn_v)s4)() == 11);

  for (size_t i = 0; i < nblock; i++) munmap(blockers[i], ps);
}

int main(void) {
  uint32_t out = 0;
  uintptr_t old_pc = 0x100000;
  uintptr_t new_pc = 0x100800;
  bool page = false;
  unsigned reg = 0;

  CHECK(relocate_insn(enc_adr(0x100, false, 0), old_pc, new_pc, &out));
  CHECK(dec_adr(out, new_pc, &page, &reg) == (int64_t)(old_pc + 0x100));
  CHECK(!page && reg == 0);

  CHECK(relocate_insn(enc_adr(2, true, 1), old_pc, new_pc, &out));
  CHECK(dec_adr(out, new_pc, &page, &reg) == (int64_t)((old_pc & ~0xfffULL) + (2ULL << 12)));
  CHECK(page && reg == 1);

  CHECK(relocate_insn(enc_imm19(0x58000000u, 4), old_pc, new_pc, &out));
  CHECK(dec_imm19(out, new_pc) == (int64_t)(old_pc + 16));

  CHECK(relocate_insn(enc_imm26(0x14000000u, 8), old_pc, new_pc, &out));
  CHECK(dec_imm26(out, new_pc) == (int64_t)(old_pc + 32));

  CHECK(relocate_insn(enc_imm19(0x54000000u, -3), old_pc, new_pc, &out));
  CHECK(dec_imm19(out, new_pc) == (int64_t)(old_pc - 12));

  CHECK(relocate_insn(enc_imm19(0x34000000u, 5), old_pc, new_pc, &out));
  CHECK(dec_imm19(out, new_pc) == (int64_t)(old_pc + 20));

  CHECK(relocate_insn((0x36000000u | ((uint64_t)2 & 0x3fff) << 5), old_pc, new_pc, &out));
  CHECK(dec_imm14(out, new_pc) == (int64_t)(old_pc + 8));

  uint32_t plain = 0xaa0103e0u;
  CHECK(relocate_insn(plain, old_pc, new_pc, &out) && out == plain);

  test_expand();
  test_hook_live();

  printf(failures ? "FAILED %d\n" : "ALL PASSED\n", failures);
  return failures != 0;
}
