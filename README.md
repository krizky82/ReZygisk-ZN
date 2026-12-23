# ReZygisk + ZN

> **Personal Use Notice:** This repository is built, tuned, and maintained primarily for **personal use** (specifically targeting `arm64-v8a` Android devices running KernelSU / SUSFS and modern Android 15–18 / HyperOS). It is published as-is with no guarantees of compatibility, stability, or ongoing support for other devices, kernels, or root managers.

**ReZygisk + ZN** is a heavily modified fork and monorepo based on **[ReZygisk](https://github.com/PerformanC/ReZygisk)** by **The PerformanC Organization**, extended with a native **Zygisk Next (ZN) API v4** loader (inspired by **ZNNext** by **VeryBaaad** and the [ZygiskNext](https://github.com/Dr-TSNG/ZygiskNext) API), a pure-Rust daemon (`zygiskd-rs`), a HyperOS spawner runtime, an optional kernel stealth LKM (`zn_spoof.ko`), and a custom KernelSU WebUI + diagnostics packager.

Standard Zygisk modules and Zygisk Next (`zn_modules.txt`) modules both run side-by-side from a single module — no separate ZNNext module or `znnd` daemon is bundled or required.

---

## Upstream Sources & Credits

- **[PerformanC/ReZygisk](https://github.com/PerformanC/ReZygisk)** — Upstream open-source Zygisk implementation (`loader`, `ptracer`, `PLTI`, `CSOLoader`, and base module structure).
- **[VeryBaaad (ZNNext)](https://github.com/VeryBaaad)** — Design inspiration for bringing Zygisk Next API compatibility to ReZygisk.
- **[Dr-TSNG/ZygiskNext](https://github.com/Dr-TSNG/ZygiskNext)** — Zygisk Next API v4 specification reference.
- **[krizky](https://github.com/krizky82)** — Rust daemon rewrite, native ZN API v4 loader, HyperOS runtime, kernel stealth LKM, WebUI, bootguard, diagnostics, and ongoing stealth/hardening modifications.

---

## Differences vs. Upstream ReZygisk

### High-Level Comparison

| Area | Upstream ReZygisk | ReZygisk + ZN (This Repo) |
| :--- | :--- | :--- |
| **Target Architecture** | `arm`, `arm64`, `x86`, `x86_64` | **`arm64-v8a` only** (all 32-bit and x86 code/packaging stripped) |
| **Daemon (`zygiskd`)** | C implementation | **Pure Rust (Edition 2024)** in `ReZygisk/zygiskd-rs/` |
| **Zygisk Next API** | Not supported | **Native ZN API v4 loader** (`libzygisk_zn.so`) + companion hosting in `zygiskd` |
| **HyperOS Support** | Standard Zygote only | **HyperOS spawner runtime** (`hyos_runtime.c`) exposed via `getRuntime()` |
| **Process Monitor** | `ptrace` attached to `init` (PID 1) | **Kernel exec trigger (`/dev/zn_exec` kexec mode)** leaving `init` untouched, with bounded-timeout `ptrace` fallback + crash-respawn supervisor |
| **Kernel Stealth** | Userspace only | Optional **LKM (`stealth-lkm/zn_spoof.ko`)** for `/dev/zn_exec`, `/proc/self/io` spoofing, `TracerPid` hiding, and kernel mapping hiding |
| **JNI Hook Resolution** | Speculative `GetMethodID` probing | **Reflection-based `getDeclaredMethods()`** resolution (avoids `NoSuchMethodError` side effects), with probing fallback |
| **ART Page Stealth** | Modifies ART pages (upstream added `mremap` later) | **`mremap` ART page stashing** scoped strictly to Zygote hooks (skipping third-party `api->hookJniNativeMethods`) + `art_stash_failed` unmap guard |
| **Loader Hardening** | C11/C17, standard `close()` | **C23 / Clang 24 + LTO**, `alloc.c` heap zeroing on `free`/`realloc`, conditional `PTRACE_GETEVENTMSG` seccomp clear, **bionic `fdsan` guard**, Android 18 `ReopenFile` fallback |
| **WebUI & Diagnostics** | Basic upstream WebUI | **Material / MUIX WebUI** with live feature toggles, monitor timing telemetry, health checks, process memory view, plus one-tap **`action.sh`** diagnostics |
| **Boot Safety** | None | **Bootguard safe-mode** automatic fallback on repeated boot failures + install-time LKM vermagic/kallsyms preflight |

---

### Systematic Breakdown of Changes

#### 1. Pure-Rust Daemon (`ReZygisk/zygiskd-rs/`)
- Replaces the C `zygiskd` daemon with a pure-Rust (Edition 2024) implementation compiled into `zygiskd64`.
- Hosts both standard Zygisk module companions and ZN API v4 companions (`connectCompanion()` socket pairs) in a root/KernelSU context.
- Adds structured diagnostics (`diag.json`), bounded shutdown joins, `ModuleList` generation fencing, `open_beneath` hardening, and unit tests (`cargo test`).

#### 2. Native Zygisk Next API v4 Loader & HyperOS Runtime (`ReZygisk/loader/src/injector/`)
- **`zn_loader.c` / `zn_guard.c` / `inline_hook.c`**: Implements Zygisk Next API v4 natively inside `libzygisk_zn.so`, loading targets declared in each module's `zn_modules.txt` (`name=...` / `path=...`, optional `companion`) before `main()` via memfd delivery.
- **`hyos_runtime.c`**: Exposes the HyperOS runtime through `getRuntime()` for HyperOS-specific spawner/process handling.
- No separate ZNNext module or `znnd` daemon is used; everything runs through the unified `zygiskd64` + `zygisk-ptrace64` pipeline.

#### 3. Monitor & Ptracer Improvements (`ReZygisk/loader/src/ptracer/`)
- **Kernel exec trigger (`kexec` mode)**: When `zn_spoof.ko` is loaded, `zygisk-ptrace64 monitor` receives exec events via `/dev/zn_exec` without attaching `ptrace` to `init` (PID 1).
- **Hardened `ptrace` fallback**: Bounded non-blocking `waitpid` deadlines (hang protection), injection/stop latency counters exported to `diag.json`, and a crash-respawn supervisor (`zn_monitor_supervise`) in `post-fs-data.sh`.
- **Conditional `ptrace_message` clear**: Queries `PTRACE_GETEVENTMSG` before invoking `entry()` so the seccomp filter is never installed on kernels that already clear `ptrace_message`.

#### 4. Loader Stealth & Compatibility (`ReZygisk/loader/src/injector/`)
- **Zero heap on `free` / `realloc` (`alloc.c`)**: Linker-wrapped (`-Wl,--wrap=free -Wl,--wrap=realloc`) wipe of freed/reallocated heap buffers to eliminate residual strings in memory.
- **Reflection-based Zygote JNI hooking (`hook.c`)**: Resolves Zygote's native methods via `Class.getDeclaredMethods()` instead of speculative `GetMethodID` calls that leave `NoSuchMethodError` traces.
- **ART method page `mremap` stashing (`hook.c`)**: Moves Zygote's ART method pages to a high-address backup VMA before `RegisterNatives`, syncs non-Zygisk mutations before `fork`, and remaps the clean backup back on child cleanup so child apps have zero `Private_Dirty` pages from Zygisk hooks. Scoped only to Zygote's own hooks so third-party `api->hookJniNativeMethods()` calls are unaffected, with an `art_stash_failed` guard preventing unsafe self-unmap.
- **Bionic `fdsan` guard (`hook.c`)**: Temporarily suppresses `android_fdsan_set_error_level(0)` around `close(fd)` in `ReopenOrDetach`, `ReopenFile`, and `rz_sanitize_fds` to prevent `SIGABRT` on Android 11–18.
- **Android 18 support (`hook.c`)**: Adds `_ZNK18FileDescriptorInfo10ReopenFile` fallback alongside `ReopenOrDetach`.
- **Modernized C23 toolchain**: Built with Clang 24, `-std=c23`, `-flto`, and vendored `PLTI` + `CSOLoader`.

#### 5. Optional Kernel Stealth Module (`stealth-lkm/zn_spoof.ko`)
- KernelSU-loadable LKM (`ksud insmod` in `post-fs-data.sh`, toggleable from the WebUI).
- Provides `/dev/zn_exec` kernel exec notification ring buffer, profile-aware `/proc/self/io` spoofing (`uid % 100000`), `TracerPid` hiding, and kernel-side injected mapping hiding (with userspace hiding as fallback).
- Install-time preflight in `customize.sh` checks running kernel `vermagic` and `kallsyms` symbols and warns if mismatched.

#### 6. Packager, WebUI, Bootguard & Diagnostics (`combined/`)
- **`combined/build.py`**: Deterministic arm64-only repacker that merges `ReZygisk` release artifacts, `libzygisk_zn.so`, `libzygisk_ptrace.so`, `zygiskd64`, `zn_spoof.ko`, WebUI, and overlays into a single verified zip with `.sha256` digests, binary version-stamp matching, and a build `.manifest.json`. Strips `updateJson` so upstream updates cannot overwrite the custom build.
- **WebUI (`combined/webroot/`)**: Material / MUIX themes with toggles for ZN loader, HyperOS hooks, and Stealth LKM, live monitor mode & timing stats, health check, process RSS list, and log viewer.
- **One-tap `action.sh`**: KernelSU Manager Action button prints a concise live health summary and saves a full timestamped diagnostic report to `/sdcard/Download/ReZygisk-ZN-diag-<STAMP>.txt`.
- **Bootguard (`combined/overlay/bootguard-service.sh`)**: Tracks failed boots and automatically enters safe mode if boot fails repeatedly.

---

## Repository Layout

```text
.
├── ReZygisk/
│   ├── common.mk                  # Shared Clang 24 / arm64-v8a build config
│   ├── Makefile                   # Top-level ReZygisk release zip builder
│   ├── loader/                    # C23 native loader, ZN v4 loader, HyperOS runtime, ptracer
│   │   ├── src/injector/          # libzygisk.so, libzygisk_zn.so, alloc.c, hook.c, hyos_runtime.c, inline_hook.c
│   │   ├── src/ptracer/           # zygisk-ptrace64 monitor & injector
│   │   ├── src/external/          # Vendored PLTI & CSOLoader
│   │   └── tests/                 # Native C unit tests
│   ├── zygiskd-rs/                # Pure-Rust (Edition 2024) zygiskd64 daemon
│   └── module/                    # Base module scripts & installer tests
├── stealth-lkm/
│   ├── zn_spoof.c                 # Optional kernel stealth & /dev/zn_exec LKM
│   └── Makefile
└── combined/
    ├── build.py                   # Combined arm64-only repacker & manifest generator
    ├── test_build.py              # Packager, syntax, stamp, and regression test suite
    ├── overlay/                   # action.sh, bootguard, SUSFS, and KSU feature scripts
    ├── webroot/                   # Material / MUIX KernelSU WebUI & status/diag shell helpers
    └── tests/                     # Bootguard shell tests
```

---

## Building & Testing

### Prerequisites
- `arm64-v8a` Android build environment (tested on-device in Termux with Clang 24 + `lld`, Rust toolchain, Python 3).
- Kernel headers/Kbuild for your target device if rebuilding `stealth-lkm/zn_spoof.ko`.

### 1. Build Loader, Rust Daemon & Base Release Zip
```sh
# Build C23 loader + Rust daemon + base ReZygisk zip
make -C ReZygisk release LLVM_BIN=/path/to/llvm-24/bin -j4
```

### 2. Repack Combined Module Zip
```sh
python3 combined/build.py \
  ReZygisk/build/out/ReZygisk-*-release.zip \
  ReZygisk/build/obj/release/loader/arm64-v8a/stripped/libzygisk_zn.so \
  ReZygisk/build/obj/release/loader/arm64-v8a/stripped/libzygisk_ptrace.so \
  ReZygisk/build/obj/release/zygiskd/arm64-v8a/zygiskd \
  stealth-lkm/zn_spoof.ko \
  combined/out/ReZygisk-ZN.zip
```

### 3. Run Tests
```sh
# Packager, script syntax, version-stamp, and stealth regression tests
(cd combined && python3 -m unittest test_build.py -v)

# Rust daemon unit tests
(cd ReZygisk/zygiskd-rs && cargo test)

# Bootguard shell tests
sh combined/tests/bootguard_test.sh
```

---

## License

Based on [PerformanC/ReZygisk](https://github.com/PerformanC/ReZygisk); see [ReZygisk/LICENSE](ReZygisk/LICENSE) and [ReZygisk/NOTICE](ReZygisk/NOTICE) for upstream licensing and attribution.
