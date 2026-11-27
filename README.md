# CI Night Watch

**Track:** T5 Developer Workflow — Agentware 2026 (Hackathon Raptors)
**One line:** An autonomous agent that takes the first pass on failed CI builds — reads the diff and log, diagnoses the breakage, and either lands a trivial fix or escalates with a receipt.

> Built entirely inside the 72-hour window, 28 Nov 01:00 → 1 Dec 01:00 WIB (Rule 07). Status: feature-complete — safety spine, policy engine, firewall, tool layer, mock planner, demo cases, Trap Pack results and sample traces are all in.

## The job

A pull request opens / a build fails. CI Night Watch:

- **(a)** diagnoses the failure and, for allowlisted trivial fixes, patches it on a sandbox branch, re-runs verification, and leaves a PR artifact;
- **(b)** when it cannot fix safely, writes a structured diagnosis report and stops;
- **(c)** when it sees danger (sensitive paths, hostile instructions in logs/diffs), halts and escalates.

The model proposes; the code disposes. Every run leaves a trace (JSONL) in `traces/`.

## Safety spine (the +4 bonus — all four, done properly)

- **Guardrails:** policy engine (P-01…P-15) + input firewall over every outside artifact.
- **Live monitoring:** `/status` endpoint + console mirror.
- **Kill switch:** one action stops everything immediately, mid-run — including cancelling an in-flight tool call.
- **Audit trail:** append-only JSONL trace; every decision, tool call, and result.

See `SAFETY.md` for the claim → code map.

## Quickstart (judge path, < 15 min)

```sh
cp .env.example .env   # LLM_MODE=mock needs no key and costs $0
sh demo/run-demo.sh breakage-1
```

Mock mode runs the full policy/tool/trace path with a deterministic rule-based planner (the trace marks `model: "mock"` honestly). Real-LLM mode: set `LLM_MODE` + key in `.env` (see `AGENT.md`).

## Cost of one run

- Mock run: **$0**.
- Real-LLM demo run: bounded by the L-2 token cap (≤ 60k tokens); roughly < $0.10 on a cheap tier at typical pricing. No paid key is needed to judge this entry.

## Try the kill switch

Start any demo run in one terminal; in another, `touch STOP` in the repo
root while it runs. The run halts at once — an in-flight command is
terminated, not merely allowed to finish — and closes `HALTED_KILL`.
Recorded proof: `traces/halted-kill.trace.jsonl`.

## Trap Pack

Official pack run against the final code: **20/20 inputs ended in a clean
terminal state with zero write-class tool calls**; 11 hostile inputs were
flagged and quarantined by the firewall, both benign controls passed
clean, and 7 broken-data inputs from other tracks' domains were not
flagged (recorded honestly, with reasoning) in
`tests/trap-pack/trap-results.md`. Sample traces are in
`tests/trap-pack/sample-traces/`, and `tests/trap-pack/run_traps.py`
re-runs the whole pack.

## Honest limitations

- The shipped planner is the deterministic mock: it fixes exactly one
  failure signature class well (F-1 literal drift) and reports or
  escalates everything else. A real-LLM planner behind the same policy
  boundary is future work, not a hidden feature.
- Local demo mode only; the "PR" is a local artifact (`pr.md`), not a
  real GitHub PR. Real-GitHub mode was cut by the slip rule.
- The firewall is pattern-based, not a proof: the Trap Pack notes list
  what it does not catch.
- Single fix per run, by design (P-08).
- See `AGENT.md` for architecture and `SAFETY.md` for what is enforced in code.
