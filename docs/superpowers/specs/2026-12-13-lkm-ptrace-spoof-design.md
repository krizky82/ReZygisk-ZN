# LKM ptrace-evidence spoof design

Date: 2026-12-13

## Intent

Hide DuckDetector's "System ptrace evidence detected" signal without editing or
flashing the kernel. The signal comes from crash_dump's `/proc/self/io` read
counts, which differ when init is under ptrace. KernelSU supports unsigned LKMs
via `ksud insmod`, so the spoof ships inside the KSU module.

## Constraints

- `CONFIG_MODULES=y`, `CONFIG_KPROBES=y`, `CONFIG_KALLSYMS_ALL=y`; signature not enforced.
- Build against `~/android_kernel_xiaomi_sm8850/out` with clang 24 in `~/toolchains/llvm-24/bin`.
- `do_io_accounting()` in `fs/proc/base.c` is static but resolvable by kprobe symbol name.
- Only alter output when the task is `crash_dump64`/`crash_dump32`; all other reads untouched.
- Include a module parameter to disable the hook without reboot.

## Approach

kprobe on `do_io_accounting` with a post-handler. On return, if the target task's
`comm` is a crash_dump binary, overwrite the seq_file buffer with calibrated
untraced I/O values. No changes to ptrace behavior or injection flow.

## Verification

1. Build `.ko`, load manually with `ksud insmod`.
2. Check dmesg for kprobe registration and no warnings.
3. Re-run DuckDetector; the Zygisk card should no longer report ptrace evidence.
4. If verified, add the `.ko` to the installer ZIP and load it from `post-fs-data.sh`.
