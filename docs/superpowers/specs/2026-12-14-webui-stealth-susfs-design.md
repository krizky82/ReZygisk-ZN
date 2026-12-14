# WebUI stealth toggle + SUSFS kernel detection — short design

Date: 2026-12-14

## Intent
Make the WebUI's stealth-module control a real persistent on/off switch instead of a one-shot reload, and make the SUSFS indicator reflect the running kernel's actual capability rather than the presence of any CLI output.

## Goals
- Toggling stealth off survives boot; toggling on survives boot.
- Toggle applies immediately (insmod/rmmod) without reboot.
- WebUI shows loaded state and persistent enabled state separately.
- SUSFS chip reports `supported (vX)`, `unsupported`, or `tool unavailable` based on a real kernel version reply.

## Non-goals / anti-goals
- No kernel changes, no new LKM functionality.
- No boot-flow changes beyond honoring the persisted flag.
- Do not touch other modules' SUSFS rules or global KernelSU feature flags.

## Constraints
- State dir `/data/adb/rezygisk-zn` is wiped at boot; persistent flags must live in `/data/adb/modules/rezygisk-zn`.
- WebUI commands run as root through KernelSU `ksu.exec`.
- `ksud susfs show version` returns a real version (`v2.4.0`) only when the kernel supports it; unsupported kernels return an error string. `ksu_susfs show version` is a fallback for non-GKI setups.
- `zn_spoof.ko` is a runtime kretprobe LKM: load/unload is immediate, but registration can fail if `do_io_accounting` is unavailable; the UI should reflect load failure via `/proc/modules`.

## Approaches considered
1. Keep the reload button and add a separate flag file — rejected: two controls for one state, confusing.
2. Persist flag in state dir — rejected: wiped at boot.
3. **Chosen:** one toggle backed by `/data/adb/modules/rezygisk-zn/stealth_disabled`; boot script honors it; toggle applies immediately; status feed exposes both states. Simple, persistent, and matches the existing `znnext_disabled` pattern.

## Design
- Boot script (`combined/overlay/susfs-post-fs-data.sh`): `insmod` only when `stealth_disabled` is absent.
- Status feed (`combined/webroot/zn_status.sh`): add `lkm_enabled` (0/1 from flag) and keep `lkm` as loaded-now; detect SUSFS by accepting only `v[0-9]*` from `ksud susfs show version`, else `ksu_susfs show version`, else unsupported/tool-unavailable.
- WebUI (`combined/webroot/app.js`): replace `lkm-reload` with `lkm-toggle`; label from `lkm_enabled`; `rmmod` + touch flag to disable, remove flag + `insmod` to enable; refresh status after; show SUSFS chip with explicit state.
- Tests (`combined/test_build.py`): assert overlay honors flag and webroot scripts/feed contain new fields/actions.

## Left to builder
- Implement the four edits above, rebuild the WebUI ZIP via `combined/build.py`, and update `HYOS_DEBUG_FINDINGS.txt` with the result.
