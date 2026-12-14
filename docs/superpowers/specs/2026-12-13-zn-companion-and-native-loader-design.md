# ZN companion support + native loader integration

Date: 2026-12-13

## Intent

Finish the ReZygisk + ZNNext merge in `zygisk-merge-clone`:
1. Implement `connectCompanion` and the companion callbacks in the native ZN loader.
2. Ship the native loader in the combined installer as the **only** ZN implementation,
   replacing the embedded stock ZNNext.

The native loader already carries its own HyperOS runtime; the combined module must
be self-contained without `znnd` or a second bundled ZNNext tree.

## Findings

- `monitor.c` only calls the native injection path (`zn_has_target` -> `trace-zn`).
  `zn_handoff_track()` is never called, so handoff-to-znnd is dead code today.
- `combined/build.py` never embeds `libzygisk_zn.so`, so native injection cannot
  find its loader at `/data/adb/modules/rezygisk/lib/arm64-v8a/libzygisk_zn.so`.
- `zn_handoff.c` (including its test suite) is complete and passing; it just needs
  to be wired into `monitor.c`.
- `ElfImg` exposes `.symtab`/`.dynsym` internals; `forEachSymbols` is now implemented
  in `zn_loader.c` (symtab first, dynsym fallback).

## Goals

- A ZN module declaring `companion` in `zn_modules.txt` can call
  `api->connectCompanion(self_handle)` and get a working socketpair; the companion
  receives it through `onModuleConnected(fd)`.
- The combined ZIP contains `lib/arm64-v8a/libzygisk_zn.so` and **no** `znnext.zip`;
  native injection is the only ZN path.
- Installation is ReZygisk's own tree (with its Zygisk modules, WebUI and sepolicy)
  plus the native ZN loader; no `znnd`, shim, or nested ZNNext module directory.
- `monitor.c` needs no mode switch: its active ZN path is already native injection.

## Non-goals / anti-goals

- No changes to `rezygiskd` or its companion ABI (companion approach B rejected).
- Stock ZNNext is intentionally removed **from the combined module**; standalone
  ZNNext installs are untouched.
- No generic Zygisk loading logic in the ZN loader (ZNNext AGENTS.md constraint).
- No copy/picking of ZNNext source; implementation stays original cleanroom code.

## Constraints

- ReZygisk native code is C18, aarch64 + armeabi-v7a; build uses Termux clang with
  `CC_ARCH='clang --target=aarch64-linux-android25'` (no NDK sysroot on device).
- `onModuleLoaded` runs at the target's entry, before `main`: single-threaded, so a
  one-time `fork()` there is safe.
- The `handle` passed to `onModuleLoaded` is the `android_dlopen_ext` handle; it is
  the key used to look up companion state.
- Companion declaration grammar: `name=<basename>|path=<abs> [companion ...] <library>`.
- `zn_loader_abi.h` already carries `companion` in each `zn_module_slot`.

## Approaches

### Companion

- **A (chosen): self-contained in the ZN loader.** At module load, if the slot has
  `companion`, create a control socketpair and fork once. Child loads
  `zn_companion_module` from the inherited memfd, calls `onCompanionLoaded()`, then
  loops receiving fds over the control channel and calls `onModuleConnected(fd)`.
  `connectCompanion(handle)` creates a data socketpair, sends the child end with
  `sendmsg(SCM_RIGHTS)`, and returns the parent end to the module. On control-channel
  EOF the child exits. Pros: no daemon changes, original code, testable. Cons:
  companion lifetime is tied to the target process.
- **B (rejected): rezygiskd companion support.** Faithful to Zygisk companions but
  requires changing the daemon protocol and loading a second module ABI there.

### Installer

- **A (rejected): ship both, flag-controlled.** Would keep `znnd`, the nested signed
  tree, WebUI shim and a dead handoff path next to a second ZN loader: two loaders
  with overlapping API implementations, and no real benefit now that the native
  loader has its own HyperOS runtime.
- **B (chosen): replace ZNNext with the native loader.** One ZN implementation, one
  module tree, no `znnd`. ReZygisk's WebUI/sepolicy stay as upstream.

## Design

### Companion (ReZygisk `loader/src/injector/zn_loader.c`)

- Add a static table mapping `dlopen` handle -> `{id, companion_ctrl_fd}`.
- `load_one_module`: keep `slot->lib_fd` open until after the optional fork. Create
  `ctrl[2]` socketpair, fork. Parent keeps `ctrl[0]`, closes `ctrl[1]` and (after
  fork) its copy of the memfd; child closes `ctrl[0]`, dlopens `zn_companion_module`
  from the memfd, calls `onCompanionLoaded()`, then loops `recvmsg` with `SCM_RIGHTS`,
  invoking `onModuleConnected(fd)` for each received fd; EOF => `_exit(0)`.
- `api_connect_companion(handle)`: look up the module; with no companion, return -1.
  Create `sv[2]`; send `sv[1]` over `ctrl[0]` with `sendmsg`+`SCM_RIGHTS`; close `sv[1]`;
  return `sv[0]`.
- Logging only, no new public headers; reuse `zygisk_next_api.h`.

### Installer (`combined/build.py` + `combined/README.md`)

- `build.py` signature becomes `build.py <ReZygisk-release.zip> <libzygisk_zn.so> <output.zip>`.
  Drop all ZNNext handling: no `znnext.zip` embed, no `customize-znnext.sh` /
  `post-fs-data-znnext.sh` / `uninstall-znnext.sh` overlays, no WebUI shim, no
  ZNNext sepolicy append, no `ZNNext` version suffix.
- Keep: dropping ReZygisk's machikado/misaki signatures for the patched scripts,
  removing `updateJson`, and re-signing `.sha256` entries for every patched file.
- Validate `libzygisk_zn.so` is an aarch64 ELF; write it to
  `lib/arm64-v8a/libzygisk_zn.so` plus `.sha256` with the module's usual permissions.
- `module.prop`: name `ReZygisk + ZN`, description "Standalone Zygisk implementation
  with the native Zygisk Next API loader."
- `monitor.c` is unchanged: its ZN-target branch already does native injection.
  `zn_handoff.c` stays compiled and unit-tested but is not used by the monitor.
- `combined/README.md`: document the native-only design and that ZNNext must not be
  installed alongside.

## Verification

1. Rebuild loader (arm64 release) and run `zn_handoff_test` — must stay ALL PASSED.
2. Add a companion integration test under `test/zn1/` (native loader + a module with
   `zn_companion_module`) and run it on device if available; otherwise at minimum a
   host build check of the new code.
3. Regenerate one combined ZIP with the fresh native loader; inspect `module.prop`,
   `lib/arm64-v8a/libzygisk_zn.so`, and confirm `znnext.zip` / shim / znnd are absent.
