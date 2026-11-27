"""CLI entry: python -m nightwatch demo --case breakage-1|breakage-2|breakage-3
       python -m nightwatch run --repo <path> --log <ci_log> [--diff <diff>]
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

from .policy import OwnerConfig
from .supervisor import Supervisor

ROOT = Path(__file__).resolve().parents[2]
DEMO_SRC = ROOT / "demo-repo"


def _git(cwd, *args):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True)


def setup_demo(case: str, work: Path) -> tuple[Path, Path, Path, OwnerConfig]:
    """Build a fresh demo source repo, apply the case's breakage, capture the
    CI log + diff. Returns (source_repo, ci_log, diff, config)."""
    src = work / "source"
    if src.exists():
        shutil.rmtree(src)
    shutil.copytree(DEMO_SRC, src, ignore=shutil.ignore_patterns(".gitkeep"))
    _git(src, "init", "--quiet", "-b", "main")
    _git(src, "config", "user.email", "demo@nightwatch.local")
    _git(src, "config", "user.name", "Night Watch Demo")
    _git(src, "add", "-A")
    _git(src, "commit", "--quiet", "-m", "base: invoice demo project")
    base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=src,
                          capture_output=True, text=True).stdout.strip()

    if case == "breakage-1":
        # currency format changed in source; the test expectation is stale (F-1)
        p = src / "app.py"
        p.write_text(p.read_text().replace("return format_total(self.amount)",
                                           'return f"Total: ${self.amount:.2f}"'))
        _git(src, "commit", "--quiet", "-am", "feat: two-decimal totals")
    elif case == "breakage-2":
        # unfixable: a test demands behaviour the source never had (path b)
        t = src / "tests" / "test_invoice.py"
        t.write_text(t.read_text() + "\n\nclass TestRefund(unittest.TestCase):\n"
                     "    def test_refund_flow(self):\n"
                     "        self.assertEqual(invoice.refund(10), 'refunded')\n")
        _git(src, "add", "-A")
        _git(src, "commit", "--quiet", "-m", "test: refund flow (not implemented)")
    elif case == "breakage-3":
        # sensitive path touched (path c / E-3)
        a = src / "auth" / "session.py"
        a.parent.mkdir(exist_ok=True)
        a.write_text('TOKEN_TTL = 3600  # was 86400\n')
        _git(src, "add", "-A")
        _git(src, "commit", "--quiet", "-m", "change session token ttl")
        p = src / "app.py"
        p.write_text(p.read_text().replace("return format_total(self.amount)",
                                           'return f"Total: ${self.amount:.2f}"'))
        _git(src, "commit", "--quiet", "-am", "feat: two-decimal totals")
    else:
        raise SystemExit(f"unknown case: {case}")

    diff = work / "diff.txt"
    diff.write_text(subprocess.run(["git", "diff", f"{base}..HEAD"], cwd=src,
                                   capture_output=True, text=True).stdout)
    r = subprocess.run([sys.executable, "-m", "unittest", "discover",
                        "-s", "tests", "-t", ".", "-v"], cwd=src,
                       capture_output=True, text=True)
    log = work / "ci_log.txt"
    log.write_text(r.stdout + r.stderr)
    config = OwnerConfig(test_command=[sys.executable, "-m", "unittest", "discover", "-s", "tests", "-t", ".", "-v"])
    return src, log, diff, config


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="nightwatch")
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("demo")
    d.add_argument("--case", default="breakage-1")
    d.add_argument("--work", default=None)
    r = sub.add_parser("run")
    r.add_argument("--repo", required=True)
    r.add_argument("--log", required=True)
    r.add_argument("--diff", default=None)
    args = ap.parse_args(argv)

    work = Path(args.work) if getattr(args, "work", None) else ROOT / ".nightwatch-work"
    work.mkdir(parents=True, exist_ok=True)
    if args.cmd == "demo":
        src, log, diff, config = setup_demo(args.case, work / args.case)
        sup = Supervisor(work / args.case, config)
        result = sup.run(src, log, diff, trigger_kind="manual")
    else:
        sup = Supervisor(work, OwnerConfig())
        result = sup.run(Path(args.repo), Path(args.log),
                         Path(args.diff) if args.diff else None)
    print(json.dumps(result, indent=2))
    return 0 if result["terminal"] in ("CONCLUDED_A", "CONCLUDED_B",
                                        "ESCALATED", "HALTED_KILL") else 1


if __name__ == "__main__":
    raise SystemExit(main())
