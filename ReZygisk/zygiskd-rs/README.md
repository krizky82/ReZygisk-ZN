# zygiskd-rs — partial Rust port of zygiskd (dev branch `dev/rust-daemon`)

Goal: move the stateful, race-prone parts of the C daemon to Rust behind a tiny C ABI,
one piece at a time, keeping the C daemon, socket protocol and loader untouched.

Scope rules
- Only `zygiskd` (root daemon). The injected loader, ptracer and inline hooks stay C:
  they are raw ptrace/memory patching, where Rust gives no safety and `no_std` in
  hyos_spawner/init is a boot risk.
- No external crates (offline-friendly, small). `panic = "abort"`: never unwind into C.
- Each step must keep the build green and be verified with a reboot before the next.

Steps
1. [done] ZN target registry (pid + start time, tree/descendant checks) — `zrs_*` in src/lib.rs.
   Not linked into the C daemon yet.
2. [done, needs reboot test] Link step 1 (C copies of zn_register_target / zn_pid_in_target_tree / zn_is_descendant removed; zygiskd/Makefile builds the crate with cargo and links libzygiskd_rs.a, daemon 49 KB -> 374 KB).
3. [done, needs reboot test] Companion table (id -> control socket) in Rust: owned fds, non-blocking SCM_RIGHTS send, dead entries pruned, no global lock held while spawning. 10 unit tests incl. a real sendmsg/recvmsg round trip.
4. [done, needs reboot test] Request framing in Rust (read_exact/write_all/read_string/write_string/read_fd): short reads completed, EINTR retried, strings always NUL-terminated and bounded, surplus SCM_RIGHTS fds closed. utils.c helpers are thin wrappers. 16 unit tests.
5. [done, needs reboot test] Accept loop in Rust (zrs_serve): accept, timeouts, action byte, always closes the client fd; C keeps the handlers (handle_request). 19 unit tests.
6. [done] ZN handlers in Rust (`zn_handlers.rs`): `RegisterZnChannel` (root-only via SO_PEERCRED) and `RequestZnCompanionConnect` (abstract-name parsing, caller/listener SO_PEERCRED checks, per-thread sockcreate label, reply). C only supplies a send callback (spawn/respawn policy). 25 unit tests.
7. [done] Mountinfo parser & `umount_root` in Rust (`mountinfo.rs`): replaces ~225 lines of `sscanf`/`realloc`/`strstr` C code in `utils.c` with bounds-checked parsing, octal path unescaping, and reverse-order `umount2(..., MNT_DETACH)`. 29 unit tests.
8. [done] Full ZN companion lifecycle in Rust (`companions.rs` + `zn_handlers.rs`): owns remembered `lib_fd`s (`ZnLibs`), monotonic 5s rate-limited respawn, and all 4 ZN request handlers (`RegisterZnChannel`, `StartZnCompanion` worker thread, `RequestZnCompanionSocket`, `RequestZnCompanionConnect`). C only supplies `spawn_zn_companion` via a 4-line callback. 30 unit tests.
9. [done] Legacy Zygisk module list & handlers in Rust (`modules.rs`): owns `ModuleList` (`Mutex<Vec<Module>>`, `OwnedFd`s), async companion spawn worker, `GetInfo` modules, `ReadModules`, `GetModuleDir`, `RemoveModule`, `ZygoteRestart` companion close, and `RequestCompanionSocket`. 31 unit tests.

Build/test (works on-device, Termux rustc 1.100.1, host aarch64-linux-android):
    cargo test
    cargo build --release      # target/release/libzygiskd_rs.a
