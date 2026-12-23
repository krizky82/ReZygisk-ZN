# Installer characterization tests (RULE-026, RULE-027)

Run from `ReZygisk/`:  `bash module/tests/installer_test.sh`

Needs bash, unzip, zip, sha256sum. Runs the real `module/src/customize.sh` (cut before its first
extraction, `@MIN_*@` placeholders filled) and `module/src/verify.sh` with stubbed `ui_print`/`abort`.
Prints `installer cases executed: N`; exits non-zero on any failure or if fewer than 40 cases ran.
Host `sha256sum` without `-s` (GNU coreutils) is wrapped; the on-device tool accepts `-s`.
To add a case: call `run_gates VAR=VAL ...` (026) or `run_verify <zip> <file>` (027) and `check`/`contains`.
