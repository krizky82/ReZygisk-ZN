# ReZygisk + native ZN loader

Repacks a ReZygisk release zip so the same module also provides the Zygisk Next
API through ReZygisk's own native loader. Zygisk modules and ZN modules both load.

    ZYGISK_SO_ARM64=/path/to/rebuilt/libzygisk.so \
      python3 -I build.py ReZygisk-*-release.zip libzygisk_zn.so libzygisk_ptrace.so zygiskd zn_spoof.ko out.zip

`ZYGISK_SO_ARM64` (required while the upstream release hardcodes `/data/adb/rezygisk`) is the
rebuilt arm64 `libzygisk.so`; the build fails if it is missing and the release copy is stale.

All three ZN-capable binaries from the `zn-handoff` branch are required:
the ptracer to inject the loader, the loader itself, and the daemon that hosts
ZN companions in a root/KSU context. Upstream binaries leave ZN inactive.

`zn_spoof.ko` is a KernelSU-loadable module (built from `stealth-lkm/`) that
spoofs `/proc/self/io` for isolated-service UIDs, clearing DuckDetector's
ptrace-on-init signal without altering injection. `post-fs-data.sh` loads it
via `ksud insmod` on every boot.

`libzygisk_zn.so` comes from the `zn-handoff` branch:

    make -C ../ReZygisk/loader BUILD_TYPE=release ARCHS=arm64-v8a \
      CC_ARCH='clang --target=aarch64-linux-android25' all

Use the two stripped binaries in `../ReZygisk/build/obj/release/loader/arm64-v8a/stripped/`.

How it works:
- The native loader is packaged as `lib/arm64-v8a/libzygisk_zn.so` and extracted
  by `customize.sh` into `lib64/libzygisk_zn.so`. ReZygisk's
  init monitor stops targets declared in a module's `zn_modules.txt` before the
  linker runs their code, injects the loader, and hands each matching module its
  library through a memfd plan.
- ZN modules load before `main()` (Zygisk Next semantics). The loader implements
  the Zygisk Next API v4 and exposes the HyperOS runtime through `getRuntime()`.
- Modules declaring `companion` get a companion process hosted by `zygiskd`
  (KSU context) with a working `connectCompanion()` socket pair.
- ReZygisk's machikado/misaki signatures are dropped because `module.prop` is
  patched. Nothing in ReZygisk checks them at runtime. `updateJson` is removed so
  an update does not silently replace this with plain ReZygisk.
- No ZNNext module, `znnd` daemon, WebUI shim, or nested signed tree is bundled.
  Do not install ZNNext separately alongside this module.

ZN module targets are declared in each module's `zn_modules.txt`:

    name=some_process companion lib/arm64-v8a/libmodule.so
    path=/system/bin/another_process lib/arm64-v8a/libmodule.so

`zn_handoff.c` remains in the ptracer source and has a passing unit suite; the
monitor uses the native injection path and does not call it.
