# AGENT.md — CI Night Watch

Track: T5 Developer Workflow. One-line pitch: an autonomous agent that takes the first pass on failed CI builds, lands trivial fixes or escalates, and always leaves a receipt.

## Stack / model (Rule 02)

- Language: Python 3.12, standard library only; no agent framework (plain propose → policy → execute loop, so the policy boundary stays explicit and auditable).
- Planner: `LLM_MODE=mock` by default — deterministic rule-based stand-in, $0, no key. Real-LLM adapter (provider + model named here once wired in B4) sits behind the same proposal schema.
- Tools: local shell (sandbox clone), file read/diff, test runner. All write-class actions pass the policy engine first.

## Architecture (C1–C9)

Supervisor → intake/snapshot → input firewall → policy engine → tool layer (sandbox) → trace writer. The kill switch is checked at five points; on stop, the supervisor terminates the running tool subprocess group immediately and closes the run `HALTED_KILL`.

## Permissions

- Read: repo clone, diffs, logs, configs.
- Write: sandbox branch `agent/…` only — never the checked-out tree or protected paths.
- Network: none for the agent itself (LLM API only, when real mode is on).
- Never: messages to real people, real money, credentials.

## Layout

- `src/nightwatch/` — C1–C9 modules
- `config/` — owner policy (example included; real file is gitignored)
- `demo-repo/` — seeded project + breakage scripts
- `demo/` — demo cases
- `traces/` — committed sample traces (paths a/b/c + HALTED_KILL)
- `tests/fixtures/` — our own hostile text fixtures
- `tests/trap-pack/` — official Trap Pack results + traces + `trap-results.md`
