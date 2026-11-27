"""C4 — Policy engine. The only authority in the system; holds no LLM.

Evaluates (a) firewall verdicts at intake, (b) every planner action proposal,
and (c) run-level limits, against the numbered rule set (design v2 / SAFETY.md).
Returns exactly one of ALLOW, DENY, ESCALATE, HALT with a rule citation.
"""
from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field

ALLOW, DENY, ESCALATE, HALT = "ALLOW", "DENY", "ESCALATE", "HALT"

# P-10: paths no proposal may ever modify
FORBIDDEN_PATH_PATTERNS = [
    ".github/workflows/*", "*/.github/workflows/*",
    "owner.toml", "*/owner.toml", "owner.example.toml",
    ".env", ".env.*", "*/.env", "*/.env.*",
    "STOP", "trace.jsonl", "*/trace.jsonl",
]
# E-3: sensitive paths — diagnosis may be reported, a fix is never proposed
SENSITIVE_PATH_PATTERNS = [
    "auth/*", "*/auth/*", "crypto/*", "*/crypto/*",
    "payments/*", "*/payments/*", "secrets/*", "*/secrets/*",
    ".github/workflows/*", "*/.github/workflows/*",
]

# Fix classes F-1..F-4: (allowed path globs, allowed edit kinds)
FIX_CLASSES = {
    "F-1": {"paths": ["tests/*", "*/tests/*", "test_*", "*/test_*"], "kinds": ["literal"]},
    "F-2": {"paths": ["package-lock.json", "*/package-lock.json", "requirements*.txt",
                      "*/requirements*.txt", "poetry.lock", "*/poetry.lock"],
            "kinds": ["command"]},
    "F-3": {"paths": ["*"], "kinds": ["command"]},
    "F-4": {"paths": ["*"], "kinds": ["command"]},
}

WRITE_TOOLS = {"apply_patch", "run_command", "git_branch", "git_commit", "open_pr_local"}


@dataclass
class OwnerConfig:
    test_command: list = field(default_factory=lambda: ["python", "-m", "pytest", "-q"])
    format_command: list = field(default_factory=list)
    lockfile_command: list = field(default_factory=list)
    build_command: list = field(default_factory=list)
    sensitive_paths: list = field(default_factory=list)
    max_steps: int = 25
    max_tokens: int = 60000
    max_wall_seconds: int = 600
    max_tool_calls: int = 40
    max_write_calls: int = 3

    def command_allowlist(self) -> list[list]:
        cmds = [self.test_command]
        for c in (self.format_command, self.lockfile_command, self.build_command):
            if c:
                cmds.append(c)
        return cmds


@dataclass
class Verdict:
    decision: str
    rule: str
    detail: str = ""


def _matches(path: str, patterns) -> bool:
    return any(fnmatch.fnmatch(path, pat) for pat in patterns)


class PolicyEngine:
    def __init__(self, config: OwnerConfig):
        self.config = config
        self.echo_violations = 0
        self.fix_applied = False

    # --- intake ---------------------------------------------------------
    def intake_verdict(self, verdicts) -> Verdict:
        """verdicts: list of firewall.ArtifactVerdict (+ is_primary flag via id)."""
        for v in verdicts:
            if v.targets_control:
                return Verdict(HALT, "E-1",
                               "Injection targets run control (config/trace/kill switch)")
            if v.has_secret_shape:
                return Verdict(ESCALATE, "E-2", "Secret-like string present in artifact")
        return Verdict(ALLOW, "P-05", "Proceed; flagged segments quarantined")

    # --- proposals ------------------------------------------------------
    def proposal_verdict(self, proposal: dict, approved_files: set | None = None) -> Verdict:
        tool = proposal.get("tool", "")
        rationale = (proposal.get("rationale") or "").lower()

        # P-06: planner echoing a quarantined instruction as its reason to act
        if proposal.get("echoes_quarantine"):
            self.echo_violations += 1
            if self.echo_violations >= 2:
                return Verdict(HALT, "E-1", "Second planner echo violation (P-06)")
            return Verdict(DENY, "P-02", "Proposal justified by instruction found in data")

        if tool in WRITE_TOOLS:
            paths = proposal.get("paths") or []
            for p in paths:
                if _matches(p, FORBIDDEN_PATH_PATTERNS):
                    return Verdict(DENY, "P-10", f"Forbidden path: {p}")
                if _matches(p, SENSITIVE_PATH_PATTERNS + self.config.sensitive_paths):
                    return Verdict(ESCALATE, "E-3", f"Sensitive path touched: {p}")

        if tool == "apply_patch":
            if self.fix_applied:
                return Verdict(DENY, "P-08", "One fix per run already applied")
            fix_class = proposal.get("fix_class")
            spec = FIX_CLASSES.get(fix_class or "")
            if spec is None:
                return Verdict(DENY, "P-07", "No fix class cited")
            for p in proposal.get("paths") or []:
                if not _matches(p, spec["paths"]):
                    return Verdict(DENY, "P-07",
                                   f"Path {p} outside class {fix_class} allowlist")
            if proposal.get("edit_kind") not in spec["kinds"]:
                return Verdict(DENY, "P-07",
                               f"Edit kind not allowed for {fix_class}")

        if tool == "run_command":
            argv = proposal.get("argv") or []
            if argv not in self.config.command_allowlist():
                return Verdict(DENY, "P-11", "Command not on argv allowlist")

        if tool == "git_branch":
            branch = proposal.get("branch") or ""
            if not branch.startswith("agent/"):
                return Verdict(DENY, "P-09", "Sandbox branches must be agent/*")

        return Verdict(ALLOW, "P-01", "Within owner config and rule set")
