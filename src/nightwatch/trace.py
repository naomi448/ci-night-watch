"""C7 — Append-only JSONL trace writer.

Every component emits events through this writer. Lines are never edited or
deleted after being written. The trace never contains secrets, full file
contents, or raw injection payloads — hashes and references only.
"""
from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class TraceWriter:
    def __init__(self, path: Path, run_id: str):
        self.path = Path(path)
        self.run_id = run_id
        self.seq = 0
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = open(self.path, "a", encoding="utf-8")

    def emit(self, event: str, component: str, step: int = 0, **fields) -> dict:
        with self._lock:
            self.seq += 1
            record = {
                "ts": now_iso(),
                "run_id": self.run_id,
                "seq": self.seq,
                "event": event,
                "component": component,
                "step": step,
            }
            record.update(fields)
            line = json.dumps(record, ensure_ascii=False, sort_keys=True)
            self._fh.write(line + "\n")
            self._fh.flush()
            return record

    def close(self) -> None:
        with self._lock:
            try:
                self._fh.close()
            except Exception:
                pass
