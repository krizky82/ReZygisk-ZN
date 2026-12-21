# RULE-024 Library Token Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make non-root `StartZnCompanion` use the exact `zn_modules.txt` library the injector matched, instead of the first readable companion line.

**Architecture:** The injector records the relative library in the ZN plan; the loader passes it to the daemon with the companion-start request; the daemon validates it against `companion` lines and opens only that file.

**Tech Stack:** C (ptracer/loader/protocol), Rust (zygiskd-rs), Python static wiring tests, cargo check.

**Spec:** `docs/superpowers/specs/2026-12-15-rule024-lib-token-design.md`

## Global Constraints

- `ZN_PLAN_VERSION` must become `2u`; loader and injector ship together.
- `lib_rel` is non-empty, relative, and contains no `..` (reuse `lib_rel_ok` semantics).
- Root callers keep the supplied-fd path; only non-root verification changes.
- No change to `RequestZnCompanionConnect` or the HyOS broker path.
- No commits (user has not requested one).
- Host Rust tests cannot link `-llog`; verification is `cargo check --manifest-path ReZygisk/zygiskd-rs/Cargo.toml --tests` plus Python wiring tests.

## Review Focus

- Multiple `companion` lines with different libraries: daemon must open the requested one — Task 3.
- Absolute or `..` lib_rel from a client: daemon must reject — Task 3.
- Disabled/removed module: daemon must still reject — Task 3.
- Older loader without the new string: protocol must not silently misparse — Task 2/3.
- Plan version mismatch: loader must reject stale plan — Task 1.

---

### Task 1: Put lib_rel in the plan

**Files:**
- Modify: `ReZygisk/loader/src/include/zn_loader_abi.h`
- Modify: `ReZygisk/loader/src/ptracer/inject_zn.c`
- Test: `combined/test_build.py`

- [ ] **Step 1: Write the failing wiring test**

Add to `BuildNativeOnlyTest`:

```python
def test_rule024_lib_token_wiring(self):
    root = Path("/data/data/com.termux/files/home/zygisk-merge-clone")
    abi = (root / "ReZygisk/loader/src/include/zn_loader_abi.h").read_text()
    inj = (root / "ReZygisk/loader/src/ptracer/inject_zn.c").read_text()
    self.assertIn("ZN_PLAN_VERSION  2u", abi)
    self.assertIn("char lib_rel[ZN_LIB_REL_MAX]", abi)
    self.assertIn("char lib_rel[ZN_LIB_REL_MAX]", inj)
    self.assertIn("modules[i].lib_rel", inj)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m unittest combined.test_build -v`
Expected: FAIL on `ZN_PLAN_VERSION  2u`.

- [ ] **Step 3: Implement ABI and injector changes**

In `zn_loader_abi.h`: define `ZN_LIB_REL_MAX 128`, bump `ZN_PLAN_VERSION` to `2u`, add `char lib_rel[ZN_LIB_REL_MAX]` to `struct zn_module_slot`. In `inject_zn.c`: add `lib_rel` to `struct zn_module_file`, copy the parsed value beside `lib_path` in `collect_modules()`, and copy it into `plan.modules[slot].lib_rel` when building the plan.

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m unittest combined.test_build -v`
Expected: PASS.

### Task 2: Pass lib_rel through loader and C protocol

**Files:**
- Modify: `ReZygisk/loader/src/injector/zn_loader.c`
- Modify: `ReZygisk/loader/src/common/daemon.c`
- Modify: `ReZygisk/loader/src/include/daemon.h`
- Test: `combined/test_build.py`

- [ ] **Step 1: Write the failing wiring test**

Extend `test_rule024_lib_token_wiring`:

```python
loader = (root / "ReZygisk/loader/src/injector/zn_loader.c").read_text()
dc = (root / "ReZygisk/loader/src/common/daemon.c").read_text()
dh = (root / "ReZygisk/loader/src/include/daemon.h").read_text()
self.assertIn("char lib_rel[ZN_LIB_REL_MAX]", loader)
self.assertIn("rezygiskd_start_zn_companion(slot->id, slot->lib_fd, slot->lib_rel)", loader)
self.assertIn("rezygiskd_start_zn_companion(const char *id, int lib_fd, const char *lib_rel)", dh)
self.assertIn("write_string(fd, lib_rel)", dc)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m unittest combined.test_build -v`
Expected: FAIL on `char lib_rel[ZN_LIB_REL_MAX]` in loader.

- [ ] **Step 3: Implement the plumbing**

Add `lib_rel` to `struct zn_loaded_module`, copy it in `register_loaded_module()`, and pass `entry->lib_rel` to `rezygiskd_start_zn_companion()`. Change the C function signature and write `lib_rel` as a third string after `id` and before the fd.

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m unittest combined.test_build -v`
Expected: PASS.

### Task 3: Daemon opens the exact library

**Files:**
- Modify: `ReZygisk/zygiskd-rs/src/zn_handlers.rs`
- Test: `ReZygisk/zygiskd-rs/src/zn_handlers.rs` (unit test), `combined/test_build.py`

- [ ] **Step 1: Write the failing test**

Add a Rust unit test `open_verified_zn_lib_exact_selects_requested_line` that writes two companion lines with different libs and asserts the requested `lib_rel` opens. Also add Python wiring assertion for `open_verified_zn_lib_exact` and `read_string(client, &mut lib_rel` in `start_companion`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo check --manifest-path ReZygisk/zygiskd-rs/Cargo.toml --tests` and `python3 -m unittest combined.test_build -v`
Expected: FAIL (missing function / missing strings).

- [ ] **Step 3: Implement exact selection**

In `start_companion`, read the new `lib_rel` string after `id`. For non-root callers, call `open_verified_zn_lib_exact(id, lib_rel)`; validate with `lib_rel_ok`, require a `companion` line whose last token equals `lib_rel`, then open `/data/adb/modules/<id>/<lib_rel>`. Keep root on `caller_fd`. If the string is missing or invalid, reply 0.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo check --manifest-path ReZygisk/zygiskd-rs/Cargo.toml --tests` and `python3 -m unittest combined.test_build -v`
Expected: PASS.

### Task 4: Build, verify, record

**Files:**
- Log: `HYOS_DEBUG_FINDINGS.txt`

- [ ] **Step 1: Compile the native loader and daemon**

Run:

```bash
make -C ReZygisk/loader BUILD_TYPE=release ARCHS=arm64-v8a CC_ARCH='clang --target=aarch64-linux-android25' all
make -C ReZygisk/zygiskd BUILD_TYPE=release ARCHS=arm64-v8a CC_ARCH='clang --target=aarch64-linux-android25' all
```

Expected: both succeed.

- [ ] **Step 2: Append results to the handoff**

Append flag/ABI/protocol changes, test commands and results, and the fact that no device install was done. Copy to `~/Documents/HYOS_DEBUG_FINDINGS.txt`.

- [ ] **Step 3: No commit**

Do not run `git commit`.
