# WebUI Stealth Toggle + SUSFS Kernel Detection Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the one-shot stealth reload button with a persistent on/off toggle and make the SUSFS indicator reflect real kernel support.

**Architecture:** A flag file in the module dir is the source of truth for persistence; the WebUI toggles it and applies `insmod`/`rmmod` immediately, and post-fs-data honors it at boot. The status feed derives loaded state from `/proc/modules` and SUSFS support from a kernel-reported version string.

**Tech Stack:** Android shell (`/system/bin/sh`), KernelSU `ksu.exec`, JavaScript WebUI, Python zip builder and `unittest`.

**Spec:** `docs/superpowers/specs/2026-12-14-webui-stealth-susfs-design.md`

## Global Constraints

- Persistent flag path: `/data/adb/modules/rezygisk-zn/stealth_disabled` (state dir is wiped at boot).
- Module path: `/data/adb/modules/rezygisk-zn`; kernel module: `zn_spoof.ko`.
- Kernel module can be loaded/unloaded at runtime; no reboot required.
- SUSFS support is true only when a version matching `v[0-9]*` is returned by `ksud susfs show version` or `ksu_susfs show version`.
- WebUI commands run as root through KernelSU `ksu.exec`.
- No commits: the user has not requested a commit.
- Tests run from the clone root: `python3 -m unittest combined.test_build -v`.

## Review Focus

- `stealth_disabled` present at boot: post-fs-data must skip `insmod` so the choice survives reboot — test in Task 2.
- `stealth_disabled` absent at boot: post-fs-data must still load `zn_spoof.ko` — test in Task 2.
- SUSFS CLI prints an error string instead of a version: UI must show unsupported, not ok — test in Task 1.
- SUSFS tool missing entirely: UI must show tool unavailable, not crash or claim supported — test in Task 1.
- Toggle clicked while a previous action is busy: `busy` guard must prevent overlap — test/manual check in Task 3.

---

### Task 1: Status feed contract

**Files:**
- Modify: `combined/webroot/zn_status.sh:31-41`
- Modify: `combined/webroot/app.js:48-61`
- Test: `combined/test_build.py:150-166`

**Interfaces:**
- Consumes: `MOD=/data/adb/modules/rezygisk-zn` (existing in `zn_status.sh:4`).
- Produces: JSON fields `lkm` (0/1 loaded now), `lkm_enabled` (0/1 persistent), `susfs_supported` (0/1), `susfs` (version string or empty/`unsupported`/`tool unavailable`).

- [ ] **Step 1: Write the failing test**

Add to `BuildNativeOnlyTest.test_native_only_zip` after the existing webroot assertions:

```python
status = z.read("webroot/zn_status.sh").decode()
self.assertIn("stealth_disabled", status)
self.assertIn("lkm_enabled", status)
self.assertIn("susfs_supported", status)
self.assertIn("ksu_susfs", status)
self.assertIn('"lkm":%s', status)
self.assertIn('"susfs_supported":%s', status)
app = z.read("webroot/app.js").decode()
self.assertIn("lkm_enabled: 1", app)
self.assertIn("susfs_supported: 1", app)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m unittest combined.test_build -v`
Expected: FAIL on `assertIn("stealth_disabled", status)`.

- [ ] **Step 3: Implement the status feed logic**

In `combined/webroot/zn_status.sh`, keep `lkm` from `/proc/modules`, add `lkm_enabled=0` with `lkm_enabled=1` when `stealth_disabled` is absent, and add a SUSFS helper that reads the first line of `ksud susfs show version`, falls back to `ksu_susfs show version`, accepts only strings matching `v[0-9]*`, and sets `susfs_supported` plus a clean `susfs` value. Add all new fields to the final `printf` JSON. Reuse existing `clean()` for strings.

- [ ] **Step 4: Update the WebUI mock**

In `combined/webroot/app.js:48-61`, add `lkm_enabled: 1` and `susfs_supported: 1` beside the existing `lkm`/`susfs` mock values.

- [ ] **Step 5: Run test to verify it passes**

Run: `python3 -m unittest combined.test_build -v`
Expected: PASS (3 tests plus new assertions).

### Task 2: Persistent boot gating

**Files:**
- Modify: `combined/overlay/susfs-post-fs-data.sh:3-6`
- Test: `combined/test_build.py:150-154`

**Interfaces:**
- Consumes: `$MODDIR/stealth_disabled`, `$MODDIR/zn_spoof.ko`.
- Produces: boot script that loads the LKM only when the flag is absent.

- [ ] **Step 1: Write the failing test**

Add to `BuildNativeOnlyTest.test_native_only_zip` next to the existing `fs_data` assertions:

```python
self.assertIn('[ ! -f "$MODDIR/stealth_disabled" ]', fs_data.decode())
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m unittest combined.test_build -v`
Expected: FAIL on the new assertion.

- [ ] **Step 3: Gate the boot load**

In `combined/overlay/susfs-post-fs-data.sh:4-6`, wrap the `ksud insmod "$MODDIR/zn_spoof.ko"` line in `[ ! -f "$MODDIR/stealth_disabled" ] && ... || true` so a missing flag loads and a present flag skips. Keep all commands tolerant under `set -e`.

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m unittest combined.test_build -v`
Expected: PASS.

### Task 3: WebUI toggle and SUSFS chip

**Files:**
- Modify: `combined/webroot/app.js:155-156`
- Modify: `combined/webroot/app.js:191-210`
- Modify: `combined/webroot/app.js:320-331`
- Test: `combined/test_build.py:160-166`

**Interfaces:**
- Consumes: `data.lkm`, `data.lkm_enabled`, `data.susfs_supported`, `data.susfs` from Task 1.
- Produces: action `lkm-toggle` writing/removing `${MOD}/stealth_disabled` and applying `rmmod`/`insmod` immediately.

- [ ] **Step 1: Write the failing test**

Add to the webroot assertions in `BuildNativeOnlyTest.test_native_only_zip`:

```python
self.assertIn('lkm-toggle', app)
self.assertIn('stealth_disabled', app)
self.assertIn('rmmod zn_spoof', app)
self.assertIn('ksud insmod', app)
self.assertIn('susfs_supported', app)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m unittest combined.test_build -v`
Expected: FAIL on `assertIn('lkm-toggle', app)`.

- [ ] **Step 3: Replace reload with toggle**

In `renderActions()`, replace the `lkm-reload` button with an `lkm-toggle` button whose label is `data.lkm_enabled === 1 ? "Disable stealth module" : "Enable stealth module"`. In the action handler, if `lkm_enabled === 1`: `rmmod zn_spoof` and `touch ${MOD}/stealth_disabled`; otherwise remove the flag and run `/data/adb/ksu/bin/ksud insmod ${MOD}/zn_spoof.ko`. Toast, `loadData()`, `render()`. Keep the existing `busy` guard around the whole handler.

- [ ] **Step 4: Make chips reflect state**

In `renderHome()`, change the stealth chip to combine loaded/enabled (e.g. `Stealth module on/off`), and the SUSFS chip to show `SUSFS vX` when `susfs_supported === 1`, `SUSFS unsupported` when `0`, and `SUSFS tool unavailable` when the field is missing/empty.

- [ ] **Step 5: Run test to verify it passes**

Run: `python3 -m unittest combined.test_build -v`
Expected: PASS.

### Task 4: Build and verify deliverable

**Files:**
- Output: `combined/out/ReZygisk-ZN-hyos.zip`
- Copy: `~/Documents/ReZygisk-ZN-hyos.zip`
- Log: `HYOS_DEBUG_FINDINGS.txt`

- [ ] **Step 1: Run the full test suite**

Run: `python3 -m unittest combined.test_build -v`
Expected: all tests PASS.

- [ ] **Step 2: Rebuild the ZIP**

Run from the clone root:

```bash
make -C ReZygisk/loader BUILD_TYPE=release ARCHS=arm64-v8a CC_ARCH='clang --target=aarch64-linux-android25' all
make -C ReZygisk/zygiskd BUILD_TYPE=release ARCHS=arm64-v8a CC_ARCH='clang --target=aarch64-linux-android25' all
B=ReZygisk/build/obj/release
python3 -I combined/build.py dl/ReZygisk-v1.0.0-release.zip "$B/loader/arm64-v8a/stripped/libzygisk_zn.so" "$B/loader/arm64-v8a/stripped/libzygisk_ptrace.so" "$B/zygiskd/arm64-v8a/zygiskd" stealth-lkm/zn_spoof.ko combined/out/ReZygisk-ZN-hyos.zip
cp combined/out/ReZygisk-ZN-hyos.zip ~/Documents/ReZygisk-ZN-hyos.zip
sha256sum combined/out/ReZygisk-ZN-hyos.zip
```

Expected: build succeeds and prints one SHA-256.

- [ ] **Step 3: Append findings**

Append to `HYOS_DEBUG_FINDINGS.txt` and copy to `~/Documents/HYOS_DEBUG_FINDINGS.txt`: the toggle flag path, SUSFS detection rule, test result, ZIP hash, and the fact that no device install was performed in this task.

- [ ] **Step 4: No commit**

Do not run `git commit`; the user has not requested one.
