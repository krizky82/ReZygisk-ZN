/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Self-contained arm64 inline hook engine for the ReZygisk ZN loader.
 *
 * Entry patch (the first instruction is always a `bti jc` landing pad so BL/BLR
 * callers keep working on BTI-guarded pages, and the original PACIASP/BTI at
 * the entry is moved into the trampoline):
 *   short form (replacement within +-128 MiB):  bti jc ; b replacement       (8 bytes)
 *   long form:  bti jc ; ldr x16,#8 ; ret x16 ; .quad replacement          (20 bytes)
 * `ret xN` is used instead of `br xN` because RET leaves BTYPE clear, so the
 * replacement and the trampoline tail need no landing pad of their own.
 *
 * Trampoline = bti jc, the stolen instructions relocated to their new address
 * (re-encoded when in range, otherwise expanded into an absolute sequence),
 * then a `ldr x17 ; ret x17` back to the first untouched instruction. A stolen
 * unconditional terminator (B/BR/RET) ends the copy: nothing past it is ours.
 *
 * Declined cleanly (ZN_FAILED), never mis-patched: functions too short to hold
 * the patch (a terminator inside the window), instructions that cannot be
 * relocated, and branches that land inside the stolen window itself.
 *
 * aarch64 only; other ABIs report failure.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "logging.h"
#include "inline_hook.h"

#if defined(__aarch64__)

#define IH_MAX          256
#define IH_LONG_WORDS   5
#define IH_SHORT_WORDS  2
#define IH_EXPAND_MAX   5                         /* words per relocated insn */
#define IH_RELAY_OFF    2048

#ifndef MAP_FIXED_NOREPLACE
  #define MAP_FIXED_NOREPLACE 0x100000
#endif

static size_t page_sz(void) {
  long s = sysconf(_SC_PAGESIZE);

  return s > 0 ? (size_t)s : 4096;
}

static uint8_t *alloc_near_page_from_maps(uintptr_t base, size_t ps, size_t tramp_sz) {
  const uintptr_t max_dist = 126ULL * 1024ULL * 1024ULL;
  uintptr_t lo_lim = base > max_dist + 0x10000ULL ? (base - max_dist) : 0x10000ULL;
  lo_lim = (lo_lim + ps - 1) & ~(uintptr_t)(ps - 1);
  uintptr_t hi_lim = (UINTPTR_MAX - base > max_dist) ? (base + max_dist) : (UINTPTR_MAX & ~(uintptr_t)(ps - 1));
  if (lo_lim >= hi_lim) return NULL;

  FILE *f = fopen("/proc/self/maps", "re");
  if (!f) return NULL;

  char line[512];
  uintptr_t prev_end = lo_lim;
  uint8_t *res = NULL;

  while (fgets(line, sizeof(line), f)) {
    uintptr_t s = 0, e = 0;
    if (sscanf(line, "%lx-%lx ", &s, &e) != 2) continue;
    if (e <= lo_lim) continue;

    uintptr_t gap_hi = s < hi_lim ? s : hi_lim;
    uintptr_t gap_lo = (prev_end + ps - 1) & ~(uintptr_t)(ps - 1);
    for (int tries = 0; tries < 4 && gap_lo < gap_hi && (gap_hi - gap_lo) >= tramp_sz; tries++, gap_lo += ps) {
      void *p = mmap((void *)gap_lo, tramp_sz, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
      if (p != MAP_FAILED && p != (void *)gap_lo) {
        munmap(p, tramp_sz);
        p = MAP_FAILED;
      }
      if (p != MAP_FAILED) {
        res = (uint8_t *)p;
        goto done;
      }
    }

    if (s >= hi_lim) {
      prev_end = hi_lim;
      break;
    }
    if (e > prev_end) prev_end = e;
  }

  if (!res) {
    uintptr_t gap_lo = (prev_end + ps - 1) & ~(uintptr_t)(ps - 1);
    if (gap_lo < hi_lim && (hi_lim - gap_lo) >= tramp_sz) {
      void *p = mmap((void *)gap_lo, tramp_sz, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
      if (p != MAP_FAILED && p != (void *)gap_lo) {
        munmap(p, tramp_sz);
        p = MAP_FAILED;
      }
      if (p != MAP_FAILED) res = (uint8_t *)p;
    }
  }

done:
  fclose(f);
  return res;
}

static uint8_t *alloc_near_page(uintptr_t target, size_t tramp_sz) {
  size_t ps = page_sz();
  /* INFO: MAP_FIXED_NOREPLACE requires a page-aligned hint. Align by page size,
             not tramp size: the latter is only safe when it equals the page size. */
  uintptr_t base = target & ~(uintptr_t)(ps - 1);
  const uintptr_t step = 1024ULL * 1024ULL; /* 1 MiB */

  for (uintptr_t i = 1; i <= 120; i++) {
    uintptr_t off = i * step;
    uintptr_t candidates[2] = { base + off, base > off ? base - off : 0 };
    for (int k = 0; k < 2; k++) {
      if (candidates[k] < 0x10000ULL) continue;
      void *p = mmap((void *)candidates[k], tramp_sz, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
      /* INFO: On kernels predating MAP_FIXED_NOREPLACE the flag is ignored and
                 addr is merely a hint, so the mapping can land far from target
                 and put the relay branch outside AArch64's ±128 MiB range. Only
                 accept the exact address requested; release any relocated map. */
      if (p != MAP_FAILED && p != (void *)candidates[k]) {
        munmap(p, tramp_sz);
        p = MAP_FAILED;
      }
      if (p != MAP_FAILED) return (uint8_t *)p;
    }
  }

  /* INFO: Densely packed VA spaces (e.g. Dart/Scudo arenas) can occupy every
             1 MiB probe point while still leaving free sub-MiB gaps inside the
             ±128 MiB branch window. Scan /proc/self/maps before falling back
             to an unconstrained far mapping. */
  uint8_t *near = alloc_near_page_from_maps(base, ps, tramp_sz);
  if (near) return near;

  void *p = mmap(NULL, tramp_sz, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  return p == MAP_FAILED ? NULL : (uint8_t *)p;
}

#define INSN_BTI_JC     0xD50324DFu
#define INSN_NOP        0xD503201Fu

struct ih_entry {
  void *target;
  uint32_t saved[IH_LONG_WORDS];
  size_t stolen_words;
  void *tramp;
  bool used;
};

static struct ih_entry g_hooks[IH_MAX];

static int64_t sign_extend(uint64_t v, unsigned bits) {
  uint64_t m = 1ULL << (bits - 1);

  return (int64_t)((v ^ m) - m);
}

static bool fits_signed(int64_t v, unsigned bits) {
  int64_t lim = 1LL << (bits - 1);

  return v >= -lim && v < lim;
}

/* INFO: Branch/literal classes whose result depends on the instruction's address. */
enum pc_kind { PC_NONE, PC_ADR, PC_ADRP, PC_LDRLIT, PC_B, PC_BL, PC_BCOND, PC_CBZ, PC_TBZ };

static enum pc_kind classify(uint32_t w) {
  if ((w & 0x9F000000u) == 0x10000000u) return PC_ADR;
  if ((w & 0x9F000000u) == 0x90000000u) return PC_ADRP;
  if ((w & 0x3B000000u) == 0x18000000u) return PC_LDRLIT;
  if ((w & 0xFC000000u) == 0x14000000u) return PC_B;
  if ((w & 0xFC000000u) == 0x94000000u) return PC_BL;
  if ((w & 0xFF000000u) == 0x54000000u) return PC_BCOND; /* B.cond & BC.cond */
  if ((w & 0x7E000000u) == 0x34000000u) return PC_CBZ;
  if ((w & 0x7E000000u) == 0x36000000u) return PC_TBZ;

  return PC_NONE;
}

static uint64_t pc_target(uint32_t w, enum pc_kind k, uint64_t pc) {
  switch (k) {
    case PC_ADR: {
      int64_t imm = sign_extend(((uint64_t)((w >> 5) & 0x7FFFFu) << 2) | ((w >> 29) & 3u), 21);

      return pc + (uint64_t)imm;
    }
    case PC_ADRP: {
      int64_t imm = sign_extend(((uint64_t)((w >> 5) & 0x7FFFFu) << 2) | ((w >> 29) & 3u), 21);

      return (pc & ~0xFFFULL) + ((uint64_t)imm << 12);
    }
    case PC_LDRLIT:
    case PC_BCOND:
    case PC_CBZ:
      return pc + (uint64_t)(sign_extend((w >> 5) & 0x7FFFFu, 19) << 2);
    case PC_TBZ:
      return pc + (uint64_t)(sign_extend((w >> 5) & 0x3FFFu, 14) << 2);
    case PC_B:
    case PC_BL:
      return pc + (uint64_t)(sign_extend(w & 0x3FFFFFFu, 26) << 2);
    default:
      return 0;
  }
}

/* INFO: Re-encode `w` (located at old_pc) so it behaves identically at new_pc,
           provided the displacement still fits its immediate. */
static bool relocate_insn(uint32_t w, uintptr_t old_pc, uintptr_t new_pc, uint32_t *out) {
  enum pc_kind k = classify(w);
  if (k == PC_NONE) {
    *out = w;

    return true;
  }

  uint64_t tgt = pc_target(w, k, old_pc);

  switch (k) {
    case PC_ADR: {
      int64_t d = (int64_t)tgt - (int64_t)new_pc;
      if (!fits_signed(d, 21)) return false;

      uint64_t u = (uint64_t)d & 0x1FFFFFu;
      *out = (w & 0x9F00001Fu) | ((uint32_t)(u & 3u) << 29) | ((uint32_t)((u >> 2) & 0x7FFFFu) << 5);

      return true;
    }
    case PC_ADRP: {
      int64_t d = ((int64_t)tgt - (int64_t)(new_pc & ~0xFFFULL)) >> 12;
      if (!fits_signed(d, 21)) return false;

      uint64_t u = (uint64_t)d & 0x1FFFFFu;
      *out = (w & 0x9F00001Fu) | ((uint32_t)(u & 3u) << 29) | ((uint32_t)((u >> 2) & 0x7FFFFu) << 5);

      return true;
    }
    case PC_LDRLIT:
    case PC_BCOND:
    case PC_CBZ: {
      int64_t d = ((int64_t)tgt - (int64_t)new_pc) >> 2;
      if (!fits_signed(d, 19)) return false;

      *out = (w & 0xFF00001Fu) | (((uint32_t)d & 0x7FFFFu) << 5);

      return true;
    }
    case PC_TBZ: {
      int64_t d = ((int64_t)tgt - (int64_t)new_pc) >> 2;
      if (!fits_signed(d, 14)) return false;

      *out = (w & 0xFFF8001Fu) | (((uint32_t)d & 0x3FFFu) << 5);

      return true;
    }
    case PC_B:
    case PC_BL: {
      int64_t d = ((int64_t)tgt - (int64_t)new_pc) >> 2;
      if (!fits_signed(d, 26)) return false;

      *out = (w & 0xFC000000u) | ((uint32_t)d & 0x3FFFFFFu);

      return true;
    }
    default:
      return false;
  }
}

#define LDR_X16_8   0x58000050u /* ldr x16, #8 */
#define LDR_X17_8   0x58000051u /* ldr x17, #8 */
#define RET_X16     0xD65F0200u
#define RET_X17     0xD65F0220u
#define BLR_X17     0xD63F0220u

static void put_quad(uint32_t *p, uint64_t v) {
  p[0] = (uint32_t)v;
  p[1] = (uint32_t)(v >> 32);
}

/* INFO: Fallback when the displacement does not fit: rebuild the instruction
           from an absolute address. Returns the number of words written, 0 if
           this instruction cannot be expanded. Never falls through into the
           next stolen instruction except where noted. */
static size_t expand_insn(uint32_t w, uintptr_t old_pc, uint32_t *o) {
  enum pc_kind k = classify(w);
  uint64_t tgt = pc_target(w, k, old_pc);
  unsigned rd = w & 0x1Fu;

  switch (k) {
    case PC_ADR:
    case PC_ADRP:
      /* ldr xd,#8 ; b +12 ; .quad */
      o[0] = 0x58000040u | rd;
      o[1] = 0x14000003u;
      put_quad(&o[2], tgt);

      return 4;
    case PC_B:
      o[0] = LDR_X17_8;
      o[1] = RET_X17;
      put_quad(&o[2], tgt);

      return 4;
    case PC_BL:
      /* ldr x17,#12 ; blr x17 ; b +12 ; .quad */
      o[0] = 0x58000071u;
      o[1] = BLR_X17;
      o[2] = 0x14000003u;
      put_quad(&o[3], tgt);

      return 5;
    case PC_BCOND: {
      unsigned cond = w & 0xFu;
      if (cond >= 14) return 0;

      /* inverted b.cond over: ldr x17,#8 ; ret x17 ; .quad  (skip 20 bytes) */
      o[0] = 0x54000000u | (5u << 5) | (cond ^ 1u);
      o[1] = LDR_X17_8;
      o[2] = RET_X17;
      put_quad(&o[3], tgt);

      return 5;
    }
    case PC_CBZ:
      o[0] = ((w ^ (1u << 24)) & 0xFF00001Fu) | (5u << 5);
      o[1] = LDR_X17_8;
      o[2] = RET_X17;
      put_quad(&o[3], tgt);

      return 5;
    case PC_TBZ:
      o[0] = ((w ^ (1u << 24)) & 0xFFF8001Fu) | (5u << 5);
      o[1] = LDR_X17_8;
      o[2] = RET_X17;
      put_quad(&o[3], tgt);

      return 5;
    case PC_LDRLIT: {
      if (w & (1u << 26)) return 0;      /* SIMD&FP literal */

      unsigned opc = (w >> 30) & 3u;
      if (opc == 3) {                    /* PRFM literal: a hint, drop it */
        o[0] = INSN_NOP;

        return 1;
      }

      unsigned s = rd == 17 ? 16 : 17;
      uint32_t ld = opc == 0 ? 0xB9400000u : opc == 1 ? 0xF9400000u : 0xB9800000u;

      /* ldr xS,#12 ; ldr rt,[xS] ; b +12 ; .quad */
      o[0] = 0x58000060u | s;
      o[1] = ld | (s << 5) | rd;
      o[2] = 0x14000003u;
      put_quad(&o[3], tgt);

      return 5;
    }
    default:
      return 0;
  }
}

/* INFO: Unconditional control-flow terminators: the function may end here. */
static bool is_terminator(uint32_t w) {
  if ((w & 0xFC000000u) == 0x14000000u) return true;      /* B */
  if ((w & 0xFFFFFC1Fu) == 0xD61F0000u) return true;      /* BR */
  if ((w & 0xFFFFFC1Fu) == 0xD65F0000u) return true;      /* RET */
  if ((w & 0xFEFFF800u) == 0xD61F0800u) return true;      /* BRAA/BRAAZ/BRAB/BRABZ */
  if ((w & 0xFFFFFBFFu) == 0xD65F0BFFu) return true;      /* RETAA / RETAB */
  if (w == 0xD69F03E0u) return true;                      /* ERET */

  return false;
}

static void emit_long_patch(uint32_t *out, uintptr_t dst) {
  out[0] = INSN_BTI_JC;
  out[1] = LDR_X16_8;
  out[2] = RET_X16;
  put_quad(&out[3], dst);
}

#ifndef PROT_BTI
  #define PROT_BTI 0x10
#endif

static bool page_has_bti(uintptr_t addr) {
  FILE *f = fopen("/proc/self/smaps", "re");
  if (!f) return false;

  char line[512];
  bool in_vma = false;
  bool has_bti = false;
  while (fgets(line, sizeof(line), f)) {
    uintptr_t s = 0, e = 0;
    if (sscanf(line, "%lx-%lx ", &s, &e) == 2) {
      in_vma = (addr >= s && addr < e);
      continue;
    }
    if (in_vma && strncmp(line, "VmFlags:", 8) == 0) {
      has_bti = (strstr(line, " bt ") != NULL || strstr(line, " bt\n") != NULL);
      break;
    }
  }
  fclose(f);
  return has_bti;
}

static bool protect_code(uintptr_t addr, size_t len, int prot) {
  size_t ps = page_sz();
  uintptr_t start = addr & ~(ps - 1);
  uintptr_t end = (addr + len + ps - 1) & ~(ps - 1);

  return mprotect((void *)start, end - start, prot) == 0;
}

static void patch_instructions(void *target, const uint32_t *words, size_t count) {
  if (count == 2 && (((uintptr_t)target & 7) == 0)) {
    uint64_t q;
    memcpy(&q, words, sizeof(q));
    __atomic_store_n((uint64_t *)target, q, __ATOMIC_RELEASE);
    return;
  }
  uint32_t *dst = (uint32_t *)target;
  for (size_t i = 0; i < count; i++) {
    __atomic_store_n(&dst[i], words[i], __ATOMIC_RELEASE);
  }
}

static struct ih_entry *find_entry(void *target) {
  for (size_t i = 0; i < IH_MAX; i++)
    if (g_hooks[i].used && g_hooks[i].target == target) return &g_hooks[i];

  return NULL;
}

static struct ih_entry *alloc_entry(void) {
  for (size_t i = 0; i < IH_MAX; i++)
    if (!g_hooks[i].used) return &g_hooks[i];

  return NULL;
}

/* INFO: Build the trampoline for the first `words` instructions of `code`.
           Returns the code buffer (rx) or NULL when it cannot be done safely. */
static bool populate_trampoline(uint8_t *mem, size_t tramp_sz, const uint32_t *code, size_t words,
                                uintptr_t target, uintptr_t relay_target) {
  uint32_t *t = (uint32_t *)mem;
  size_t n = 0;
  t[n++] = INSN_BTI_JC;

  uintptr_t win_lo = target, win_hi = target + words * 4;
  bool ended = false;

  for (size_t i = 0; i < words; i++) {
    uint32_t w = code[i];
    uintptr_t old_pc = target + i * 4;

    enum pc_kind k = classify(w);
    if (k != PC_NONE && k != PC_ADRP) {
      uint64_t tg = pc_target(w, k, old_pc);
      if (tg >= win_lo && tg < win_hi) {
        LOGW("inline: insn %zu (%08x) targets the stolen window; declining", i, w);

        return false;
      }
    }

    uintptr_t new_pc = (uintptr_t)(t + n);
    uint32_t r;
    if (relocate_insn(w, old_pc, new_pc, &r)) {
      t[n++] = r;
    } else {
      size_t e = expand_insn(w, old_pc, t + n);
      if (e == 0) {
        LOGW("inline: insn %zu (%08x) cannot be relocated; declining", i, w);

        return false;
      }

      n += e;
    }

    if (is_terminator(w)) {
      ended = true;

      break;
    }
  }

  if (!ended) {
    int64_t back_disp = ((int64_t)(target + words * 4) - (int64_t)(uintptr_t)&t[n]) >> 2;
    if (fits_signed(back_disp, 26)) {
      t[n++] = 0x14000000u | ((uint32_t)back_disp & 0x3FFFFFFu);
    } else {
      t[n++] = LDR_X17_8;
      t[n++] = RET_X17;
      put_quad(&t[n], (uint64_t)(target + words * 4));
      n += 2;
    }
  }

  if (relay_target != 0) {
    emit_long_patch((uint32_t *)(mem + IH_RELAY_OFF), relay_target);
  }

  __builtin___clear_cache((char *)mem, (char *)mem + tramp_sz);
  if (mprotect(mem, tramp_sz, PROT_READ | PROT_EXEC) != 0) {
    LOGE("inline: trampoline mprotect rx failed");

    return false;
  }

  return true;
}

static bool ih_hook_locked(void *target, void *replacement, void **original) {
  if (!target || !replacement) return false;
  if (((uintptr_t)target & 3) != 0 || ((uintptr_t)replacement & 3) != 0) {
    LOGW("inline: target %p or replacement %p is not 4-byte aligned", target, replacement);

    return false;
  }

  if (find_entry(target)) {
    LOGW("inline: target %p already hooked", target);

    return false;
  }

  struct ih_entry *e = alloc_entry();
  if (!e) {
    LOGE("inline: hook table full");

    return false;
  }

  size_t tramp_sz = page_sz();
  uint8_t *mem = alloc_near_page((uintptr_t)target, tramp_sz);
  if (!mem) {
    LOGE("inline: trampoline mmap failed");

    return false;
  }

  const uint32_t *code = (const uint32_t *)target;

  /* INFO: Prefer the atomic 8-byte short form (`bti jc ; b dest`). If `replacement` is
             out of ±128 MiB range, branch to an in-range relay stub inside `mem + IH_RELAY_OFF`. */
  int64_t disp = ((int64_t)(uintptr_t)replacement - (int64_t)((uintptr_t)target + 4)) >> 2;
  bool can_short = (((uintptr_t)replacement & 3) == 0) && fits_signed(disp, 26);
  uintptr_t relay_target = 0;

  if (!can_short) {
    uintptr_t relay = (uintptr_t)(mem + IH_RELAY_OFF);
    int64_t rdisp = ((int64_t)relay - (int64_t)((uintptr_t)target + 4)) >> 2;
    if (fits_signed(rdisp, 26)) {
      disp = rdisp;
      can_short = true;
      relay_target = (uintptr_t)replacement;
    }
  }

  size_t words = can_short ? IH_SHORT_WORDS : IH_LONG_WORDS;

  /* INFO: The function must be at least `words` instructions long: an
             unconditional terminator before the last stolen slot means the next
             bytes may belong to another function. */
  for (size_t i = 0; i + 1 < words; i++) {
    if (is_terminator(code[i])) {
      LOGW("inline: function at %p is too short for a %zu-word patch (terminator at %zu); declining",
           target, words, i);
      munmap(mem, tramp_sz);

      return false;
    }
  }

  if (!populate_trampoline(mem, tramp_sz, code, words, (uintptr_t)target, relay_target)) {
    munmap(mem, tramp_sz);

    return false;
  }
  void *tramp = mem;

  memcpy(e->saved, code, words * 4);
  e->stolen_words = words;

  int rx_prot = PROT_READ | PROT_EXEC | (page_has_bti((uintptr_t)target) ? PROT_BTI : 0);
  if (!protect_code((uintptr_t)target, words * 4, rx_prot | PROT_WRITE)) {
    LOGE("inline: cannot make target writable");
    munmap(tramp, tramp_sz);

    return false;
  }

  uint32_t patch[IH_LONG_WORDS];
  if (can_short) {
    patch[0] = INSN_BTI_JC;
    patch[1] = 0x14000000u | ((uint32_t)disp & 0x3FFFFFFu);
  } else {
    emit_long_patch(patch, (uintptr_t)replacement);
  }

  /* Publish trampoline before patching target so concurrent callers never see NULL *original. */
  if (original) __atomic_store_n(original, tramp, __ATOMIC_RELEASE);

  patch_instructions(target, patch, words);

  __builtin___clear_cache((char *)target, (char *)target + words * 4);
  if (!protect_code((uintptr_t)target, words * 4, rx_prot))
    LOGE("inline: failed to restore RX protection at %p", target);

  e->target = target;
  e->tramp = tramp;
  e->used = true;

  LOGI("inline: hooked %p -> %p (%s, tramp %p)", target, replacement,
       can_short ? "short" : "long", tramp);

  return true;
}

static bool ih_unhook_locked(void *target) {
  struct ih_entry *e = find_entry(target);
  if (!e) return false;

  int rx_prot = PROT_READ | PROT_EXEC | (page_has_bti((uintptr_t)target) ? PROT_BTI : 0);
  if (!protect_code((uintptr_t)target, e->stolen_words * 4, rx_prot | PROT_WRITE)) {
    LOGE("inline: unhook cannot make target writable");

    return false;
  }

  patch_instructions(target, e->saved, e->stolen_words);

  __builtin___clear_cache((char *)target, (char *)target + e->stolen_words * 4);
  if (!protect_code((uintptr_t)target, e->stolen_words * 4, rx_prot))
    LOGE("inline: unhook failed to restore RX protection at %p", target);

  /* INFO: The trampoline is intentionally leaked: another thread may still be
             executing inside it, and unmapping it would crash that thread. */

  memset(e, 0, sizeof(*e));

  LOGI("inline: unhooked %p", target);

  return true;
}

/* INFO: The hook table and code patching are shared by every module thread. */
static pthread_mutex_t g_ih_lock = PTHREAD_MUTEX_INITIALIZER;
static _Atomic pid_t g_ih_lock_owner;

static void ih_lock(void) {
  pthread_mutex_lock(&g_ih_lock);
  atomic_store_explicit(&g_ih_lock_owner, (pid_t)syscall(SYS_gettid), memory_order_release);
}

static void ih_unlock(void) {
  atomic_store_explicit(&g_ih_lock_owner, 0, memory_order_release);
  pthread_mutex_unlock(&g_ih_lock);
}

void ih_release_stale_locks(void) {
  if (atomic_load_explicit(&g_ih_lock_owner, memory_order_acquire) == (pid_t)syscall(SYS_gettid)) ih_unlock();
}

bool ih_hook(void *target, void *replacement, void **original) {
  ih_lock();
  bool ok = ih_hook_locked(target, replacement, original);
  ih_unlock();

  return ok;
}

bool ih_unhook(void *target) {
  ih_lock();
  bool ok = ih_unhook_locked(target);
  ih_unlock();

  return ok;
}

#else /* !aarch64 */

bool ih_hook(void *target, void *replacement, void **original) {
  (void)target; (void)replacement; (void)original;

  return false;
}

bool ih_unhook(void *target) {
  (void)target;

  return false;
}

void ih_release_stale_locks(void) {}

#endif
