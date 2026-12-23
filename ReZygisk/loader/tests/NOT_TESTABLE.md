# Not host-testable (Phase 1 characterization)

- RULE-030 (monitor mode selection, `loader/src/ptracer/monitor.c`, `zn_exec_init` ~1362-1379 and
  `claim_init_tracer` ~711-729): the logic is in `static` functions that open `/dev/zn_exec`,
  register with the monitor's epoll loop and `PTRACE_SEIZE` pid 1. There is no pure decision
  function; exercising it needs a rooted device with (or without) the kernel module. A host test
  would need the mode choice extracted (e.g. `choose_mode(zn_exec_ok, seize_errno)`); not done in
  Phase 1 (no production refactor).
- See `analysis/zygisk/PHASE1_TEST_MAP.md` for the partially testable rules (011, 024, 038).
