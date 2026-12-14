# ZN Companion + Native-Only Installer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give the native ZN loader a working `connectCompanion`, and make the combined installer ship that loader as the sole ZN implementation.

**Architecture:** Companion support is a self-contained fork + `SCM_RIGHTS` fd-passing helper in ReZygisk's loader, wired to `zn_module_slot.companion`. The installer drops the embedded stock ZNNext and instead places `libzygisk_zn.so` in the ReZygisk module tree; `monitor.c` already injects it natively.

**Tech Stack:** C18 / Android clang (aarch64), Python 3 (`zipfile`), on-device ptrace test harness under `test/zn1/`.

**Spec:** `docs/superpowers/specs/2026-12-13-zn-companion-and-native-loader-design.md`

## Global Constraints

- Work only in `zygisk-merge-clone`; never modify the original `zygisk-merge` tree.
- ReZygisk native code is C18 with `-D_GNU_SOURCE`; ZN API version 4, HyOS runtime API version 1.
- Build command: `make -C ReZygisk/loader BUILD_TYPE=release ARCHS=arm64-v8a CC_ARCH='clang --target=aarch64-linux-android25' all` (no NDK sysroot on this device).
- Prebuilt `libplti.a` / `libcsoloader.a` must be restored from the original tree if `make clean` is run; sub-make writes them to a stray path in this environment.
- Cleanroom rule from `ZNNext/AGENTS.md`: implement from first principles; do not copy or pick ZNNext source/binaries.
- Companion declaration grammar: `name=<basename>|path=<abs> [companion ...] <library>` (parsed by `inject_zn.c`).
- Do not commit changes until the user explicitly asks.

## Review Focus

- Companion child must never run the target's `main()` — child calls `onCompanionLoaded()`, serves fds, then `_exit()`s. Test: Task 1 stub child exits after stop.
- `connectCompanion` after the companion child is gone must return -1, never a stale fd. Test: Task 1 stop-then-connect.
- A module without the `companion` flag must get -1 from `connectCompanion`. Test: Task 2 loader test with a non-companion module.
- Repeated `connectCompanion` calls must deliver distinct socketpairs to `onModuleConnected`. Test: Task 1 two connects with distinct payloads.
- Combined ZIP must contain no ZNNext leftovers (`znnext.zip`, shim, znnd startup) and all `.sha256` entries must match. Test: Task 3 build test.

---

### Task 1: Companion fd-passing helper

**Files:**
- Create: `ReZygisk/loader/src/injector/zn_companion.h`
- Create: `ReZygisk/loader/src/injector/zn_companion.c`
- Create: `ReZygisk/loader/tests/zn_companion_test.c`
- Modify: `ReZygisk/loader/Makefile:36-42`

**Interfaces:**
- Consumes: nothing from earlier tasks.
- Produces:
  ```c
  struct zn_companion_ops {
    void (*on_load)(void *ctx, int lib_fd);
    void (*on_fd)(void *ctx, int fd);
  };
  struct zn_companion *zn_companion_start(const char *id, int lib_fd, void *ctx,
                                          const struct zn_companion_ops *ops);
  int zn_companion_connect(struct zn_companion *c);
  void zn_companion_stop(struct zn_companion *c);
  ```
  `zn_companion_start` forks; child calls `ops->on_load` with the inherited `lib_fd`,
  then loops receiving `SCM_RIGHTS` fds and calls `ops->on_fd`, exiting on EOF.
  Parent keeps the control fd. `zn_companion_connect` returns the parent data fd or -1.

- [ ] **Step 1: Write the failing test**

`ReZygisk/loader/tests/zn_companion_test.c`: host test with `on_load` writing a "ready" byte to a pipe; `on_fd` reading one byte from the received fd and writing it to a result pipe. Start companion, wait for ready, call `zn_companion_connect()` twice, write `'A'` and `'B'` to the returned fds, read two bytes from the result pipe and assert they are `"AB"`. Then `zn_companion_stop()`, waitpid the child and assert it exited. Assert `zn_companion_connect()` after stop returns -1. Assert two connects produced two different fd numbers.

- [ ] **Step 2: Run the test to verify it fails**

Run: `cd ReZygisk/loader && clang -D_GNU_SOURCE -Isrc/include -Isrc/injector tests/zn_companion_test.c src/injector/zn_companion.c -o "$TMPDIR/zn_companion_test" && "$TMPDIR/zn_companion_test"`
Expected: compile failure, `zn_companion.h: No such file or directory`.

- [ ] **Step 3: Implement `zn_companion.h` / `zn_companion.c`**

Create a `socketpair(AF_UNIX, SOCK_STREAM)` as the control channel, `fork()`. Child closes the parent end, calls `on_load`, then `recvmsg()` loop with a `cmsghdr` `SCM_RIGHTS` buffer; each received fd goes to `on_fd`; EOF closes the inherited `lib_fd` and `_exit(0)`. Parent closes the child end and stores the control fd. `zn_companion_connect` creates a data socketpair, sends its child end via `sendmsg`+`SCM_RIGHTS`, closes the sent fd, returns the parent end. `zn_companion_stop` closes the control fd. Prefix every log with `zn-companion`.

- [ ] **Step 4: Add `src/injector/zn_companion.c` to `ZN_LOADER_SRCS` in `ReZygisk/loader/Makefile`**

- [ ] **Step 5: Run the test to verify it passes**

Run: the Step 2 command.
Expected: `ALL PASSED`.

- [ ] **Step 6: Verify the release build still compiles**

Run: `make -C ReZygisk/loader BUILD_TYPE=release ARCHS=arm64-v8a CC_ARCH='clang --target=aarch64-linux-android25' all`
Expected: exit 0, `libzygisk_zn.so` rebuilt.

### Task 2: Wire companion into the ZN loader

**Files:**
- Modify: `ReZygisk/loader/src/injector/zn_loader.c`
- Create: `test/zn1/companion_mod.c`
- Create: `test/zn1/run_companion.sh`

**Interfaces:**
- Consumes: `zn_companion_start/connect/stop` (Task 1), `struct zn_module_slot` (`zn_loader_abi.h`, has `companion`), `struct ZygiskNextCompanionModule` (`zygisk_next_api.h`).
- Produces: working `api_connect_companion(void *handle)`; module state table keyed by dlopen handle.

- [ ] **Step 1: Write the failing on-device test module**

`test/zn1/companion_mod.c` exports `zn_module` and `zn_companion_module`. `onModuleLoaded` calls `api->connectCompanion(self_handle)` and logs the fd; if fd < 0 it logs `COMPANION_FAIL`. It also calls `api->connectCompanion(NULL)` and logs `BOGUS_HANDLE_REJECTED` only when the result is -1. `onCompanionLoaded` logs `COMPANION_LOADED`. `onModuleConnected(fd)` writes `COMPANION_CONNECTED` to the fd, closes it. `run_companion.sh` pushes the module to `/data/local/tmp/znt/mods/zncomp/`, writes `zn_modules.txt` containing `name=hyos_spawner companion libcompanion.so`, runs the existing `zn_test_launch` harness, and greps logcat for the four markers.

- [ ] **Step 2: Run the test to verify it fails**

Run: `rish -c 'sh /data/local/tmp/znt/../<pushed path>/run_companion.sh'` (after pushing with the script's own copy commands).
Expected: logcat shows `COMPANION_FAIL` / `connectCompanion not implemented`.

- [ ] **Step 3: Implement companion state in `zn_loader.c`**

Add a static `struct zn_loaded_module { void *handle; struct zn_companion *companion; }` table. In `load_one_module`, for `slot->companion`, keep `slot->lib_fd` open, call `zn_companion_start(...)`, register the handle, and only then close the loader-side memfd. The child callback `dlopen`s `zn_companion_module` from the memfd, calls `onCompanionLoaded()`, and exposes `onModuleConnected` to the helper via `ops->on_fd`. `api_connect_companion(handle)` looks up the module and returns `zn_companion_connect()`; unknown handle or no companion returns -1. Remove the stale "connectCompanion not implemented" comment.

- [ ] **Step 4: Run the on-device test to verify it passes**

Run: the Step 2 script.
Expected: logcat shows `COMPANION_LOADED`, `COMPANION_CONNECTED`, `BOGUS_HANDLE_REJECTED`, and a non-negative fd; no `COMPANION_FAIL`.

### Task 3: Rewrite the combined installer for native-only ZN

**Files:**
- Modify: `combined/build.py`
- Rewrite: `combined/README.md`
- Delete: `combined/overlay/customize-znnext.sh`, `combined/overlay/post-fs-data-znnext.sh`, `combined/overlay/uninstall-znnext.sh`, `combined/overlay/znnext-shim.js`
- Create: `combined/test_build.py`

**Interfaces:**
- Consumes: ReZygisk release ZIP, `libzygisk_zn.so` path.
- Produces: combined ZIP with native ZN loader, no ZNNext artifacts.

- [ ] **Step 1: Write the failing build test**

`combined/test_build.py` (Python `unittest`): synthesize a minimal ReZygisk-like ZIP (`module.prop` with `id=rezygisk`, `customize.sh`, `post-fs-data.sh`, `uninstall.sh`, `lib/arm64-v8a/libzygisk_ptrace.so`, `machikado.test`, sig files) and a 64-byte fake aarch64 ELF. Run `build.py rz.zip libzygisk_zn.so out.zip`. Assert: output contains `lib/arm64-v8a/libzygisk_zn.so` and its `.sha256`; does **not** contain `znnext.zip`, `znnext-shim.js`, or any `znnext*` entry; `module.prop` has `name=ReZygisk + ZN`, no `updateJson`, and a description mentioning the native ZN loader; patched scripts contain no `start_znnext`; every `*.sha256` equals `sha256` of its base entry.

- [ ] **Step 2: Run the test to verify it fails**

Run: `python3 -m unittest discover -s combined -p 'test_build.py' -v`
Expected: FAIL — current `build.py` takes a ZNNext ZIP as arg 2 and embeds `znnext.zip`.

- [ ] **Step 3: Rewrite `combined/build.py`**

Change signature to `build.py <ReZygisk-release.zip> <libzygisk_zn.so> <output.zip>`. Remove ZNNext reads, version-from-filename logic, shim writing, and all overlay patching that referenced ZNNext. Keep: dropping `machikado.*`/`misaki.sig`, removing `updateJson`, rewriting `name`/`version`/`description`, and recomputing `.sha256` for patched entries. Validate the loader file starts with `\x7fELF` and has `e_machine == 183` (aarch64); write it as `lib/arm64-v8a/libzygisk_zn.so` with the source ZIP's permissions for that directory (default `0o100644`). Preserve the existing ZIP entry metadata loop.

- [ ] **Step 4: Run the build test to verify it passes**

Run: the Step 2 command.
Expected: OK.

- [ ] **Step 5: Rewrite `combined/README.md`**

Document: native-only design, build command, that ZN modules declare targets in `zn_modules.txt`, that the module is self-contained (no separate ZNNext install), and that `zn_handoff.c` remains unit-tested but unused by the monitor.

- [ ] **Step 6: Build the real ZIP and inspect it**

Run:
```
python3 -I combined/build.py dl/ReZygisk-v1.0.0-release.zip \
  ReZygisk/build/obj/release/loader/arm64-v8a/stripped/libzygisk_zn.so \
  out/ReZygisk-v1.0.0+ZN-native.zip
python3 -c "import zipfile; z=zipfile.ZipFile('out/ReZygisk-v1.0.0+ZN-native.zip'); print(z.read('module.prop').decode()); print([n for n in z.namelist() if 'znnext' in n or 'libzygisk_zn' in n])"
```
Expected: module.prop shows `ReZygisk + ZN`, the loader is present, and the filtered list contains only the loader entry.

### Task 4: Final verification

**Files:** none (verification only).

- [ ] **Step 1: Re-run the handoff unit suite**

Run: `cd ReZygisk/loader && clang -D_GNU_SOURCE -Isrc/include -Isrc/ptracer tests/zn_handoff_test.c src/ptracer/zn_handoff.c -llog -o "$TMPDIR/zn_handoff_test" && "$TMPDIR/zn_handoff_test"`
Expected: `ALL PASSED`.

- [ ] **Step 2: Confirm no ZNNext references remain in the shipped artifacts**

Run:
```bash
python3 -c "import zipfile,hashlib; z=zipfile.ZipFile('out/ReZygisk-v1.0.0+ZN-native.zip'); ns=z.namelist(); assert not any('znnext' in n for n in ns), [n for n in ns if 'znnext' in n]; bad=[n for n in ns if n.endswith('.sha256') and hashlib.sha256(z.read(n[:-7])).hexdigest().encode()!=z.read(n)]; assert not bad, bad; print('ZIP OK')"
grep -n 'znnext' combined/build.py || true
```
Expected: `ZIP OK`; no `znnext` hits in `combined/build.py` (README may mention "do not install ZNNext separately").

- [ ] **Step 3: Report artifact paths and git status**

Run: `git -C ReZygisk status --short` and `ls -l out`.
Expected: only intended source changes; new ZIP present.
