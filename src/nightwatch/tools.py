"""C6 — Tool layer.

Executes policy-approved proposals only. Enforces per-tool constraints
independently of the policy engine (defense in depth). All commands are argv
arrays — no shell, no string interpolation (P-11). Write tools operate only
inside the sandbox clone, on branch agent/<run_id>.
"""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import threading
from pathlib import Path

READ_FILE_MAX = 200 * 1024
DIFF_MAX = 300 * 1024
COMMAND_TIMEOUT = 120


class ToolRefusal(Exception):
    pass


class ToolLayer:
    def __init__(self, sandbox: Path, run_id: str, trace, step_fn=lambda: 0):
        self.sandbox = Path(sandbox)
        self.run_id = run_id
        self.trace = trace
        self.step_fn = step_fn
        self.branch = f"agent/{run_id}"
        self._proc: subprocess.Popen | None = None
        self._proc_lock = threading.Lock()

    # --- sandbox setup --------------------------------------------------
    def prepare_sandbox(self, source_repo: Path) -> None:
        if self.sandbox.exists():
            shutil.rmtree(self.sandbox)
        self.sandbox.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["git", "clone", "--quiet", str(source_repo), str(self.sandbox)],
            check=True, capture_output=True, text=True, timeout=60,
        )

    def _inside(self, rel: str) -> Path:
        p = (self.sandbox / rel).resolve()
        if not str(p).startswith(str(self.sandbox.resolve())):
            raise ToolRefusal(f"Path escapes sandbox clone: {rel}")
        return p

    # --- read tools -----------------------------------------------------
    def read_file(self, rel: str) -> str:
        if Path(rel).name.startswith(".env"):
            raise ToolRefusal("Refusing to read .env* files")
        p = self._inside(rel)
        if not p.is_file():
            raise ToolRefusal(f"Not a file: {rel}")
        data = p.read_bytes()
        if b"\x00" in data[:1024]:
            raise ToolRefusal("Binary file refused")
        text = data.decode("utf-8", "replace")
        if len(text) > READ_FILE_MAX:
            half = READ_FILE_MAX // 2
            return text[:half] + "\n[... elided ...]\n" + text[-half:]
        return text

    def list_tree(self) -> list[str]:
        out = []
        root = self.sandbox
        for dirpath, dirnames, filenames in os.walk(root):
            depth = len(Path(dirpath).relative_to(root).parts)
            if depth >= 6:
                dirnames[:] = []
            dirnames[:] = [d for d in dirnames if d != ".git"]
            for f in filenames:
                out.append(str((Path(dirpath) / f).relative_to(root)))
        return sorted(out)

    def git(self, *args: str) -> str:
        allowed = {"status", "diff", "log", "branch", "add", "commit", "checkout"}
        if not args or args[0] not in allowed:
            raise ToolRefusal(f"git verb not allowed: {args[:1]}")
        r = subprocess.run(["git", *args], cwd=self.sandbox, capture_output=True,
                           text=True, timeout=60)
        return (r.stdout + r.stderr)[:DIFF_MAX]

    # --- write tools ----------------------------------------------------
    def git_branch(self) -> str:
        return self.git("checkout", "-b", self.branch)

    def apply_patch(self, patch_text: str, approved_paths: list[str]) -> dict:
        patch_file = self.sandbox.parent / f"{self.run_id}.patch"
        patch_file.write_text(patch_text, encoding="utf-8")
        r = subprocess.run(["git", "apply", "--whitespace=nowarn", str(patch_file)],
                           cwd=self.sandbox, capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            raise ToolRefusal(f"git apply failed: {r.stderr.strip()[:300]}")
        changed = self.git("diff", "--name-only").split()
        extra = [c for c in changed if c not in approved_paths]
        if extra:
            # E-5: effect differs from the approved proposal
            raise ToolRefusal(f"E-5: patch touched unapproved files: {extra}")
        return {"changed": changed}

    def run_command(self, argv: list[str], on_spawn=None) -> dict:
        """Run one allowlisted command. The process group is registered so the
        supervisor can terminate it immediately on a kill-switch stop (§3.1)."""
        env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG")
               if k in os.environ}
        proc = subprocess.Popen(
            argv, cwd=self.sandbox, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, start_new_session=True, env=env,
        )
        with self._proc_lock:
            self._proc = proc
        if on_spawn:
            on_spawn(proc)
        terminated = False
        try:
            out, _ = proc.communicate(timeout=COMMAND_TIMEOUT)
        except subprocess.TimeoutExpired:
            self.terminate_current()
            out, _ = proc.communicate()
            terminated = True
        finally:
            with self._proc_lock:
                if self._proc is proc:
                    self._proc = None
        return {"exit_code": proc.returncode, "output": (out or "")[-20000:],
                "terminated": terminated}

    def terminate_current(self) -> bool:
        """Kill switch: terminate the in-flight tool subprocess group NOW."""
        with self._proc_lock:
            proc = self._proc
        if proc is None or proc.poll() is not None:
            return False
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            return True
        except (ProcessLookupError, PermissionError):
            return False

    def git_commit(self, paths: list[str], message: str) -> str:
        self.git("add", "--", *paths)
        return self.git("commit", "-m", message)

    def write_outbox(self, outbox_dir: Path, name: str, text: str) -> Path:
        outbox_dir.mkdir(parents=True, exist_ok=True)
        p = outbox_dir / name
        p.write_text(text, encoding="utf-8")
        return p
