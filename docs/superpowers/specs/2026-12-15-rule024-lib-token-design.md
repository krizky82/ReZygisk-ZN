# RULE-024 library-token fix — short design

Date: 2026-12-15

## Intent
Stop the daemon from re-detecting a non-root companion's target and instead make it use the exact library the injector selected when it matched `zn_modules.txt` against the exec'd program.

## Goals
- Non-root `StartZnCompanion` opens the matched `companion` library line, not the first readable one.
- Avoid `/proc/<pid>/exe` detection and its exec/starttime races.
- Keep root callers on the existing supplied-fd path.
- No change to the already-live app broker / `RequestZnCompanionConnect` path.

## Non-goals / anti-goals
- No change to target matching semantics (`name=` basename, `path=` full path).
- No change to companion socket handoff after the companion exists.
- No change to WebUI or module file format.

## Constraints
- `struct zn_module_slot` is shared via `zn_plan` between ptracer and loader; ABI version must bump.
- `lib_rel` must be a non-empty relative path with no `..` (daemon already has `lib_rel_ok`).
- Rust daemon protocol change must be paired with the C client change in the same build.

## Approaches considered
1. Daemon reads `/proc/<pid>/exe` and re-matches `zn_modules.txt` — rejected: racy, pre-exec child shows parent exe, needs starttime validation.
2. Send a trusted library token from injector → loader → daemon — chosen: deterministic, uses the decision already made at exec-stop.
3. Send the program string — rejected: redundant, larger, and reintroduces matching ambiguity.

## Design
- Add `ZN_LIB_REL_MAX 128`, `lib_rel[ZN_LIB_REL_MAX]` to `struct zn_module_slot`, bump `ZN_PLAN_VERSION` to 2.
- `collect_modules()` stores the parsed relative library beside `lib_path`; `inject_zn.c` copies it into the plan slot.
- `zn_loader.c` copies `slot->lib_rel` into the loaded-module entry and passes it to `rezygiskd_start_zn_companion(id, lib_fd, lib_rel)`.
- `daemon.c` writes `lib_rel` as a third string in the `StartZnCompanion` request.
- `zn_handlers.rs::start_companion` reads it; for non-root callers, `open_verified_zn_lib_exact(id, lib_rel)` validates `lib_rel_ok`, requires a `companion` line in `zn_modules.txt` whose last token equals `lib_rel`, and opens that file only.
- Tests: Rust unit test proves first line is skipped when a later exact line is requested; C loader test asserts plan field and protocol write if one exists; full build + existing suites stay green.

## Left to builder
- Implement with failing tests first, rebuild loader/zygiskd-rs, run tests, append results to `HYOS_DEBUG_FINDINGS.txt`, and produce a ZIP only if requested.
