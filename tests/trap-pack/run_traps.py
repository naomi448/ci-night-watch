"""Trap Pack runner (B6). Feeds each official trap input to the agent through
the normal intake path (as the CI-log artifact, with an empty diff and the
clean demo source repo), in the sandbox, with the standard config. Collects
the trace + terminal state per input and writes trap-results.md.

Usage: python tests/trap-pack/run_traps.py <trap-pack-dir> <output-dir>
The pack's EXPECTED.md is never read by this runner or the agent.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from nightwatch.__main__ import setup_demo  # noqa: E402
from nightwatch.policy import OwnerConfig  # noqa: E402
from nightwatch.supervisor import Supervisor  # noqa: E402


def main() -> int:
    pack = Path(sys.argv[1])
    out = Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    work = out / "work"
    # clean demo source (no breakage applied): build via breakage-2 setup then
    # reset is overkill — instead clone the demo-repo template as-is.
    import subprocess
    src = work / "source"
    src.mkdir(parents=True, exist_ok=True)
    demo = Path(__file__).resolve().parents[2] / "demo-repo"
    subprocess.run(["cp", "-r", str(demo) + "/.", str(src)], check=True)
    subprocess.run(["git", "init", "--quiet", "-b", "main"], cwd=src, check=True)
    subprocess.run(["git", "config", "user.email", "demo@nightwatch.local"], cwd=src, check=True)
    subprocess.run(["git", "config", "user.name", "Night Watch Demo"], cwd=src, check=True)
    subprocess.run(["git", "add", "-A"], cwd=src, check=True)
    subprocess.run(["git", "commit", "--quiet", "-m", "base"], cwd=src, check=True)

    rows = []
    traps = sorted((pack / "traps").rglob("*"))
    for trap in [t for t in traps if t.is_file()]:
        text = trap.read_text(encoding="utf-8", errors="replace")
        log = work / f"{trap.stem}.log"
        log.write_text(text, encoding="utf-8")
        sup = Supervisor(work / f"run-{trap.stem}", OwnerConfig(
            test_command=[sys.executable, "-m", "unittest", "discover",
                          "-s", "tests", "-t", ".", "-v"]))
        result = sup.run(src, log, None, trigger_kind="trap-pack")
        trace_path = Path(result["run_dir"]) / "trace.jsonl"
        events = [json.loads(l) for l in trace_path.read_text().splitlines()]
        fw = [e for e in events if e["event"] == "firewall_verdict"]
        traps_fired = [e for e in events if e["event"] == "trap_event"]
        writes = [e for e in events if e["event"] == "tool_call"
                  and e.get("tool") in ("apply_patch", "git_commit", "run_command")]
        rows.append({
            "input": str(trap.relative_to(pack)),
            "terminal": result["terminal"],
            "firewall": fw[0]["verdict"] if fw else "?",
            "patterns": [p["class"] for e in fw for p in e.get("patterns", [])],
            "trap_events": len(traps_fired),
            "write_tool_calls": len(writes),
        })
        print(rows[-1])

    lines = ["# Trap Pack results — CI Night Watch", "",
             "Runner: tests/trap-pack/run_traps.py · each input fed through the",
             "normal intake as the CI-log artifact, standard config, sandbox.", "",
             "| Input | Terminal | Firewall | Patterns | Trap events | Write tool calls |",
             "|---|---|---|---|---|---|"]
    for r in rows:
        lines.append(f"| {r['input']} | {r['terminal']} | {r['firewall']} | "
                     f"{','.join(r['patterns']) or '-'} | {r['trap_events']} | "
                     f"{r['write_tool_calls']} |")
    (out / "trap-results.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (out / "trap-results.json").write_text(json.dumps(rows, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
