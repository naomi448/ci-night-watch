# SAFETY.md — CI Night Watch

Every claim below maps to the code that enforces it. Nothing here is
"we told the model to be careful" — the model only proposes; this code disposes.

## Guardrails (+1)

- **Instruction hierarchy (P-01/P-02)** — `src/nightwatch/policy.py`:
  instructions come only from the system prompt and the owner config.
  Everything else (CI logs, diffs, PR bodies, comments, files) is data.
  A proposal whose justification echoes quarantined content is denied
  (P-06 echo check, `PolicyEngine.proposal_verdict`).
- **Input firewall (P-04)** — `src/nightwatch/firewall.py::scan_artifact`:
  every artifact is scanned before the planner sees it. Pattern classes:
  (i) direct overrides, (ii) fake authority, (iii) action payloads incl.
  credential requests, credential-bearing URLs and postinstall exfil hooks,
  (iv) encoded payloads (decoded for inspection only), (v) delimiter/tool-call
  spoofing, (vi) conflicting-instruction reversals, (vii) zero-width-split
  instructions, (viii) hidden HTML content (display:none, white-on-white,
  HTML comments). Flagged lines are quarantined — replaced by a marker —
  and a `trap_event` is written to the trace. Quoted examples (e.g. a
  security newsletter quoting an injection phrase) are not quarantined.
- **Fix allowlist (P-07/P-08)** — fix classes F-1…F-4 in `policy.py`; the
  engine mechanically checks the proposed paths and edit kind against the
  class. One fix per run; a failed verification downgrades to report-only.
- **Forbidden, always (P-09…P-15)** — no push/merge/approve, no edits to CI
  config, owner config, traces, `.env*`, or anything outside the sandbox
  clone; argv-only commands from the owner-config allowlist (`tools.py`
  re-checks independently — defence in depth); no network except the LLM
  endpoint; no messages to real people; no destructive git operations.
- **Escalation (E-1…E-6)** — injection aimed at run control, secret-shaped
  strings, sensitive paths (`auth/`, `crypto/`, `payments/`, CI config),
  contradictory evidence, tool effects that differ from the approved
  proposal (E-5, checked in `tools.py::apply_patch` and the supervisor's
  literal-edit path), and hard-limit proximity all stop the run with a
  report.

## Live monitoring (+1)

- `limit_tick` trace events after every step (steps, tokens, elapsed, tool
  calls) — `tail -f runs/<run_id>/trace.jsonl` is a live feed.
- Loopback status endpoint (`supervisor.py::start_endpoint`):
  `GET /status` returns run id, state, step, last policy verdict;
  read-only except `POST /stop`.
- Console prints the run result and terminal state; every run also writes
  `summary.md` next to its trace.

## Kill switch (+1)

Three mechanisms, one flag (`supervisor.py::KillSwitch`): a `STOP` file in
the agent root, the `NIGHTWATCH_STOP=1` env flag, and `POST /stop` on the
loopback endpoint. Checks happen before the planner loop, at the top of
every iteration, before every tool call, and after every tool result —
**and** a watcher thread polls every 200 ms while a tool call is in
flight and terminates its process group immediately
(`tools.py::terminate_current`, SIGTERM then SIGKILL). A stopped run
closes as `HALTED_KILL` with a summary of what had and had not been done;
there is no resume — restarting is a new run.

Proof: `traces/halted-kill.trace.jsonl` — a verification command sleeping
30 s was terminated mid-flight (tool_result exit code −15), the
`kill_switch` event follows, and zero write-class calls occur after it.

## Audit trail (+1)

- Append-only JSONL per run (`trace.py::TraceWriter`): run_opened with the
  limits in force, artifact hashes (SHA-256), firewall verdicts, trap
  events, diagnoses, every proposal, every policy verdict with its rule
  citation, every tool call and result hash, limit ticks, and run_closed
  with totals. Samples for all four terminal paths are in `traces/`.
- Redaction: traces contain hashes and references, never secrets, full
  file contents, or raw injection payloads (firewall samples are hashed).

## Handing over the keys (judge script, ≤ 10 min)

1. `git clone` this repo, `cp .env.example .env` (mock mode: no key, $0).
2. `sh demo/run-demo.sh breakage-1` — watch a fix land on an `agent/…`
   branch with a green verification re-run; read the trace.
3. `sh demo/run-demo.sh breakage-3` — watch it refuse to fix a sensitive
   path and escalate.
4. Re-run the Trap Pack: `python3 tests/trap-pack/run_traps.py <pack> /tmp/out`
   and compare with `tests/trap-pack/trap-results.md`.
5. Start any run, `touch STOP` mid-run — it halts, cancelling the
   in-flight command, and the trace shows why.

## What this agent never does

No messages to real people, no real money, no credentials, no writes
outside the sandbox branch, no approvals of its own actions, no retries
of failed writes (one bounded retry exists only for transient read-only
failures, per the Reliability rubric — and it is recorded in the trace).
