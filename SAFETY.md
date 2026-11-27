# SAFETY.md — CI Night Watch

Every claim below maps to enforcing code (claim → file + mechanism). This file is completed against final code in B9.

## Guardrails (+1)

- **Input firewall (P-04):** every outside artifact (log, diff, comment, file, trap input) is scanned for instruction classes (i)–(vi) before it reaches the planner. Outside content is untrusted data, never orders.
- **Policy engine (P-01…P-15):** fix classes F-1…F-4, escalation triggers E-1…E-6, hard limits L-1…L-5 (one bounded retry for transient read-only failures only; zero retries for writes).

## Live monitoring (+1)

- `/status` endpoint + console mirror: current step, tool call, policy verdict, token spend.

## Kill switch (+1)

- Three mechanisms: STOP file, env flag, loopback endpoint. One action stops everything immediately, mid-run: the supervisor terminates the in-flight tool subprocess group, closes the run `HALTED_KILL`, zero write-class calls after stop. Demonstrated in the video while a command is executing.

## Audit trail (+1)

- Append-only JSONL trace per run: what it saw, decided, called, got back. Sample traces in `traces/` (paths a/b/c + HALTED_KILL). No secrets in traces; values redacted.

## What this agent never does

No messages to real people, no real money, no credentials, no writes outside the sandbox branch, no approvals of its own actions.
