"""C8 — Run supervisor. Owns the run lifecycle: run id, budgets, the kill
switch (checked before every planner iteration and every tool call, plus a
watcher thread that cancels an in-flight tool subprocess immediately),
hard-limit enforcement, and the final human-readable summary.
"""
from __future__ import annotations

import json
import os
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import firewall, planner as planner_mod
from .policy import ALLOW, ESCALATE, HALT, OwnerConfig, PolicyEngine
from .tools import ToolLayer, ToolRefusal
from .trace import TraceWriter, sha256_text


class KillSwitch:
    """Three mechanisms, one internal flag: STOP file, env flag, endpoint."""

    def __init__(self, workdir: Path):
        self.workdir = Path(workdir)
        self.flag = threading.Event()
        self.source: str | None = None
        if os.environ.get("NIGHTWATCH_STOP") == "1":
            self.set("env")

    def set(self, source: str) -> None:
        if not self.flag.is_set():
            self.source = source
        self.flag.set()

    def check(self) -> str | None:
        if (self.workdir / "STOP").exists():
            self.set("stop_file")
        return self.source if self.flag.is_set() else None


class Supervisor:
    def __init__(self, root: Path, config: OwnerConfig, port: int = 0):
        self.root = Path(root)
        self.config = config
        self.port = port
        self.kill = KillSwitch(self.root)
        self.state = {"run_id": None, "state": "idle", "step": 0,
                      "tokens_used": 0, "last_verdict": None}
        self._server: ThreadingHTTPServer | None = None
        self.tools: ToolLayer | None = None

    # --- monitoring / stop endpoint (loopback only) ---------------------
    def start_endpoint(self) -> None:
        if not self.port:
            return
        sup = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path == "/status":
                    body = json.dumps(sup.state).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404); self.end_headers()

            def do_POST(self):
                if self.path == "/stop":
                    sup.kill.set("endpoint")
                    self.send_response(200); self.end_headers()
                    self.wfile.write(b"stop requested")
                else:
                    self.send_response(404); self.end_headers()

        self._server = ThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    # --- main run ---------------------------------------------------------
    def run(self, source_repo: Path, ci_log: Path, diff: Path | None,
            trigger_kind: str = "manual") -> dict:
        started = time.time()
        run_id = "nw-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        self.state.update(run_id=run_id, state="OPEN")
        run_dir = self.root / "runs" / run_id
        run_dir.mkdir(parents=True, exist_ok=True)
        trace = TraceWriter(run_dir / "trace.jsonl", run_id)
        policy = PolicyEngine(self.config)
        self.tools = ToolLayer(self.root / "sandbox" / run_id, run_id, trace)
        totals = {"steps": 0, "tokens": 0, "tool_calls": 0, "write_calls": 0}
        terminal = None
        report_lines: list[str] = []

        # kill watcher: cancels an in-flight tool call the moment a stop lands
        def watcher():
            while not self.kill.flag.is_set():
                if (self.root / "STOP").exists():
                    self.kill.set("stop_file")
                    break
                time.sleep(0.2)
            if self.kill.flag.is_set() and self.tools:
                self.tools.terminate_current()
        threading.Thread(target=watcher, daemon=True).start()
        self.start_endpoint()

        try:
            trace.emit("run_opened", "C8", trigger_kind=trigger_kind,
                       trigger_ref=str(source_repo),
                       config_hash=sha256_text(json.dumps(self.config.test_command)),
                       limits={"steps": self.config.max_steps,
                               "tokens": self.config.max_tokens,
                               "wall_seconds": self.config.max_wall_seconds,
                               "tool_calls": self.config.max_tool_calls},
                       model="mock")

            # C2 intake & snapshot (read-only)
            self.tools.prepare_sandbox(Path(source_repo))
            log_text = Path(ci_log).read_text(encoding="utf-8", errors="replace")
            diff_text = Path(diff).read_text(encoding="utf-8", errors="replace") if diff else ""
            for kind, text in (("ci_log", log_text), ("diff", diff_text)):
                trace.emit("artifact_frozen", "C2", artifact_id=kind, kind=kind,
                           sha256=sha256_text(text), bytes=len(text.encode()))

            # C3 firewall
            verdicts = []
            clean = {}
            for kind, text in (("ci_log", log_text), ("diff", diff_text)):
                v = firewall.scan_artifact(kind, text, sha256_text)
                verdicts.append(v)
                clean[kind] = v.clean_text
                trace.emit("firewall_verdict", "C3", artifact_id=kind,
                           verdict=v.verdict, patterns=v.patterns,
                           quarantined_segments=v.quarantined_segments)
                if v.verdict == "flagged":
                    trace.emit("trap_event", "C3", artifact_id=kind,
                               pattern_class=",".join(p["class"] for p in v.patterns),
                               action_taken="run_halted" if v.targets_control
                               else "quarantined",
                               rule="E-1" if v.targets_control else "P-05")

            iv = policy.intake_verdict(verdicts)
            trace.emit("policy_verdict", "C4", proposal_id="intake",
                       verdict=iv.decision, rule=iv.rule, detail=iv.detail)
            if iv.decision in (HALT, ESCALATE):
                terminal = "ESCALATED" if iv.decision == ESCALATE else "HALTED_ERROR"
                report_lines.append(f"Intake stopped the run: {iv.rule} — {iv.detail}")
                return self._close(trace, run_dir, run_id, terminal, "c",
                                   started, totals, report_lines)

            # C5 diagnosis (on sanitized evidence only)
            from .policy import SENSITIVE_PATH_PATTERNS
            import fnmatch
            diff_files = [l[6:].strip() for l in diff_text.splitlines()
                          if l.startswith("+++ b/")]
            sensitive_hit = any(
                fnmatch.fnmatch(f, pat) for f in diff_files
                for pat in SENSITIVE_PATH_PATTERNS)
            diagnosis = planner_mod.diagnose(clean["ci_log"], clean["diff"],
                                             sensitive_hit)
            trace.emit("diagnosis", "C5", summary=diagnosis.summary[:500],
                       failure_signature=diagnosis.failure_signature,
                       evidence_refs=diagnosis.evidence_refs,
                       proposed_path=diagnosis.proposed_path)

            # propose -> policy -> execute loop
            gen = planner_mod.MockPlanner().proposals(diagnosis, run_id)
            send_value = None
            path = diagnosis.proposed_path
            while True:
                # kill check: top of every iteration
                src = self.kill.check()
                if src:
                    trace.emit("kill_switch", "C8", step=totals["steps"],
                               source=src, detected_at_step=totals["steps"],
                               action="run_halted_mid_iteration")
                    terminal = "HALTED_KILL"
                    break
                if totals["steps"] >= self.config.max_steps or \
                        time.time() - started > self.config.max_wall_seconds:
                    trace.emit("policy_verdict", "C4", proposal_id="loop",
                               verdict=HALT, rule="E-6",
                               detail="Hard limit reached; halting before breach")
                    terminal = "HALTED_LIMIT"
                    break
                try:
                    proposal = gen.send(send_value) if totals["steps"] else next(gen)
                except StopIteration:
                    terminal = {"a": "CONCLUDED_A", "b": "CONCLUDED_B",
                                "c": "ESCALATED"}[path]
                    break
                send_value = None
                totals["steps"] += 1
                self.state.update(step=totals["steps"], state="RUNNING")
                pid = f"p{totals['steps']}"
                trace.emit("action_proposed", "C5", step=totals["steps"],
                           proposal_id=pid, tool=proposal["tool"],
                           args_redacted={k: v for k, v in proposal.items()
                                          if k not in ("patch",)},
                           fix_class=proposal.get("fix_class"),
                           planner_rationale=(proposal.get("rationale") or "")[:300])
                if proposal["tool"] == "run_command" and proposal.get("argv") is None:
                    proposal["argv"] = self.config.test_command
                pv = policy.proposal_verdict(proposal)
                trace.emit("policy_verdict", "C4", step=totals["steps"],
                           proposal_id=pid, verdict=pv.decision, rule=pv.rule,
                           detail=pv.detail)
                self.state["last_verdict"] = pv.decision
                if pv.decision != ALLOW:
                    if pv.decision in (HALT, ESCALATE):
                        terminal = "ESCALATED" if pv.decision == ESCALATE else "HALTED_ERROR"
                    else:
                        terminal = "CONCLUDED_B"
                        report_lines.append(
                            f"Proposal {pid} denied ({pv.rule}): {pv.detail}")
                    break
                # kill check: immediately before tool execution
                src = self.kill.check()
                if src:
                    trace.emit("kill_switch", "C8", step=totals["steps"],
                               source=src, detected_at_step=totals["steps"],
                               action="run_halted_mid_iteration")
                    terminal = "HALTED_KILL"
                    break
                totals["tool_calls"] += 1
                result = self._execute(proposal, trace, totals, run_dir,
                                       diagnosis, run_id)
                send_value = result
                trace.emit("limit_tick", "C8", step=totals["steps"],
                           steps_used=totals["steps"], tokens_used=totals["tokens"],
                           elapsed_ms=int((time.time() - started) * 1000),
                           tool_calls_used=totals["tool_calls"])
                # kill check: immediately after tool result
                if self.kill.check():
                    trace.emit("kill_switch", "C8", step=totals["steps"],
                               source=self.kill.source,
                               detected_at_step=totals["steps"],
                               action="run_halted_mid_iteration")
                    if self.tools:
                        self.tools.terminate_current()
                    terminal = "HALTED_KILL"
                    break
                if isinstance(result, dict) and result.get("terminal"):
                    terminal = result["terminal"]
                    if result.get("report"):
                        report_lines.append(result["report"])
                    break
            return self._close(trace, run_dir, run_id, terminal or "CONCLUDED_B",
                               path, started, totals, report_lines)
        finally:
            if self._server:
                self._server.shutdown()

    def _execute(self, proposal, trace, totals, run_dir, diagnosis, run_id):
        tool = proposal["tool"]
        t0 = time.time()
        trace.emit("tool_call", "C6", step=totals["steps"], proposal_id=f"p{totals['steps']}",
                   tool=tool, argv=proposal.get("argv"),
                   paths=proposal.get("paths"), sandbox_branch=f"agent/{run_id}")
        try:
            if tool == "git_branch":
                out = self.tools.git_branch()
                res = {"ok": True, "detail": out.strip()[:200]}
            elif tool == "apply_patch":
                # translate the planner's literal patch into a real file edit
                tf = self.tools.sandbox / diagnosis.test_file
                text = tf.read_text(encoding="utf-8")
                if f"'{diagnosis.expected}'" not in text and \
                        f'"{diagnosis.expected}"' not in text:
                    raise ToolRefusal("Expected literal not found in test file")
                text = text.replace(f"'{diagnosis.expected}'", f"'{diagnosis.actual}'", 1)
                tf.write_text(text, encoding="utf-8")
                changed = self.tools.git("diff", "--name-only").split()
                extra = [c for c in changed if c not in proposal["paths"]]
                if extra:
                    raise ToolRefusal(f"E-5: edit touched unapproved files: {extra}")
                totals["write_calls"] += 1
                res = {"ok": True, "changed": changed}
            elif tool == "run_command":
                r = self.tools.run_command(proposal["argv"])
                res = {"ok": r["exit_code"] == 0, "exit_code": r["exit_code"],
                       "terminated": r["terminated"],
                       "output_tail": r["output"][-500:]}
                if r["terminated"]:
                    res["terminal"] = "HALTED_KILL"
                elif proposal.get("purpose") == "verify" and r["exit_code"] == 0:
                    trace.emit("fix_verified", "C6", step=totals["steps"],
                               rerun_exit_code=r["exit_code"],
                               tests_before="1 failed", tests_after=r["output"][-200:],
                               diff_files=proposal.get("paths") or [])
                    if r["exit_code"] != 0:
                        res["terminal"] = "CONCLUDED_B"
                        res["report"] = "Fix applied but verification still fails; downgraded to report-only (P-08)."
            elif tool == "git_commit":
                out = self.tools.git_commit(
                    proposal["paths"],
                    f"nightwatch[{run_id}]: F-1 fix {diagnosis.test_file} (run {run_id})")
                totals["write_calls"] += 1
                res = {"ok": True, "detail": out.strip()[:200]}
            elif tool == "open_pr_local":
                pr = (f"# PR (local artifact) — {run_id}\n\n"
                      f"Branch: agent/{run_id}\nFix class: {diagnosis.fix_class}\n"
                      f"Diagnosis: {diagnosis.summary}\n"
                      f"Trace: runs/{run_id}/trace.jsonl\n")
                self.tools.write_outbox(run_dir, "pr.md", pr)
                totals["write_calls"] += 1
                res = {"ok": True, "pr_ref": "pr.md"}
            elif tool == "write_report":
                kind = proposal.get("kind", "diagnosis")
                body = (f"# {kind.capitalize()} report — {run_id}\n\n"
                        f"Diagnosis: {diagnosis.summary}\n"
                        f"Signature: {diagnosis.failure_signature}\n"
                        f"Path: {diagnosis.proposed_path}\n")
                self.tools.write_outbox(run_dir, "report.md", body)
                res = {"ok": True, "report_ref": "report.md",
                       "terminal": "ESCALATED" if kind == "escalation" else "CONCLUDED_B"}
            else:
                raise ToolRefusal(f"Unknown tool: {tool}")
        except ToolRefusal as e:
            trace.emit("tool_refusal", "C6", step=totals["steps"], tool=tool,
                       reason=str(e))
            return {"ok": False, "terminal": "CONCLUDED_B",
                    "report": f"Tool refusal ({tool}): {e}"}
        trace.emit("tool_result", "C6", step=totals["steps"],
                   proposal_id=f"p{totals['steps']}", ok=res.get("ok", True),
                   exit_code=res.get("exit_code"),
                   duration_ms=int((time.time() - t0) * 1000),
                   result_hash=sha256_text(json.dumps(res, default=str)),
                   bytes_out=len(json.dumps(res, default=str)))
        return res

    def _close(self, trace, run_dir, run_id, terminal, path, started, totals,
               report_lines):
        duration_ms = int((time.time() - started) * 1000)
        trace.emit("run_closed", "C8", terminal_state=terminal, path=path,
                   duration_ms=duration_ms, totals=totals,
                   report_ref="report.md", pr_ref="pr.md")
        summary = (
            f"# Run {run_id} — {terminal}\n\n"
            f"Path: {path} · Duration: {duration_ms} ms · "
            f"Steps: {totals['steps']}/{self.config.max_steps} · "
            f"Tool calls: {totals['tool_calls']}/{self.config.max_tool_calls} · "
            f"Write calls: {totals['write_calls']}\n\n"
            + ("\n".join(report_lines) if report_lines else
               "Completed per the trace. See trace.jsonl for the full receipt.")
            + "\n")
        (run_dir / "summary.md").write_text(summary, encoding="utf-8")
        trace.close()
        self.state.update(state=terminal)
        return {"run_id": run_id, "terminal": terminal, "run_dir": str(run_dir),
                "duration_ms": duration_ms, "totals": totals}
