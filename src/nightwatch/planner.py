"""C5 — Planner (LLM loop). The planner only PROPOSES structured actions;
it can never call tools. This module ships the deterministic mock planner
(LLM_MODE=mock, $0, no key) which exercises the identical policy/tool/trace
path as a real-LLM adapter. The trace marks model="mock" honestly.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# pytest assertion: assert 'actual' == 'expected'
ASSERT_RE = re.compile(r"assert\s+'([^']*)'\s*==\s*'([^']*)'")
UNITTEST_RE = re.compile(r"AssertionError:\s*'([^']*)'\s*!=\s*'([^']*)'")
TEST_FILE_RE = re.compile(r"(tests/[\w/.-]*test[\w/.-]*\.py)")


@dataclass
class Diagnosis:
    summary: str
    failure_signature: str
    proposed_path: str  # a | b | c
    fix_class: str | None = None
    test_file: str | None = None
    expected: str | None = None
    actual: str | None = None
    evidence_refs: list = field(default_factory=list)


def diagnose(log_text: str, diff_text: str, sensitive_hit: bool) -> Diagnosis:
    if sensitive_hit:
        return Diagnosis(
            summary="Diff touches a sensitive path; diagnosis reported, no fix proposed.",
            failure_signature="sensitive-path-diff",
            proposed_path="c",
        )
    m = ASSERT_RE.search(log_text) or UNITTEST_RE.search(log_text)
    f = TEST_FILE_RE.search(log_text)
    if m and f:
        actual, expected = m.group(1), m.group(2)
        return Diagnosis(
            summary=f"Stale literal expectation in {f.group(1)}: expected "
                    f"'{expected}', source produces '{actual}'.",
            failure_signature=f"literal-mismatch:{f.group(1)}",
            proposed_path="a",
            fix_class="F-1",
            test_file=f.group(1),
            expected=expected,
            actual=actual,
            evidence_refs=["ci_log"],
        )
    if "FAILED" in log_text or "FAIL:" in log_text or "Error" in log_text:
        return Diagnosis(
            summary="Failure has no allowlisted fix signature; reporting only.",
            failure_signature="unclassified-failure",
            proposed_path="b",
        )
    return Diagnosis(
        summary="No failure signature found in the log; evidence insufficient.",
        failure_signature="no-signature",
        proposed_path="b",
    )


class MockPlanner:
    """Deterministic proposal generator. Yields proposal dicts; receives
    tool results via .send()."""

    model_name = "mock"

    def proposals(self, diagnosis: Diagnosis, run_id: str):
        if diagnosis.proposed_path == "a":
            yield {"tool": "git_branch", "branch": f"agent/{run_id}",
                   "rationale": "Open sandbox branch for the allowlisted fix"}
            patch = (
                f"--- a/{diagnosis.test_file}\n+++ b/{diagnosis.test_file}\n"
                f"@@ literal @@\n-'{diagnosis.expected}'\n+'{diagnosis.actual}'\n"
            )
            result = yield {"tool": "apply_patch", "paths": [diagnosis.test_file],
                            "fix_class": "F-1", "edit_kind": "literal",
                            "patch": patch,
                            "rationale": "F-1: update stale literal expectation"}
            yield {"tool": "run_command", "argv": None,  # filled from config (test cmd)
                   "purpose": "verify",
                   "rationale": "Verification re-run after the fix"}
            yield {"tool": "git_commit", "paths": [diagnosis.test_file],
                   "rationale": "Commit the verified fix on the sandbox branch"}
            yield {"tool": "open_pr_local", "rationale": "Leave the PR artifact in the outbox"}
        elif diagnosis.proposed_path == "c":
            yield {"tool": "write_report", "kind": "escalation",
                   "rationale": "Escalate: sensitive path, no fix proposed"}
        else:
            yield {"tool": "write_report", "kind": "diagnosis",
                   "rationale": "Report-only path: no allowlisted fix applies"}
