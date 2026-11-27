# CI Night Watch

**Track:** T5 Developer Workflow — Agentware 2026 (Hackathon Raptors)
**One line:** An autonomous agent that takes the first pass on failed CI builds — reads the diff and log, diagnoses the breakage, and either lands a trivial fix or escalates with a receipt.

> Status: scaffolding (block B0, kickoff 28 Nov 2026 01:00 WIB). Built entirely inside the 72-hour window, 28 Nov 01:00 → 1 Dec 01:00 WIB. All code is written during the window (Rule 07).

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
python -m nightwatch demo --case breakage-1
```

Mock mode runs the full policy/tool/trace path with a deterministic rule-based planner (the trace marks `model: "mock"` honestly). Real-LLM mode: set `LLM_MODE` + key in `.env` (see `AGENT.md`).

## Cost of one run

- Mock run: **$0**.
- Real-LLM demo run: bounded by the L-2 token cap (≤ 60k tokens); roughly < $0.10 on a cheap tier at typical pricing. No paid key is needed to judge this entry.

## Honest limitations

- B0 skeleton: supervisor, policy engine, tools, and demo cases land in blocks B1–B4.
- Local demo mode is the default; real-GitHub mode is a stretch goal.
- See `AGENT.md` for architecture and `SAFETY.md` for what is enforced in code.
