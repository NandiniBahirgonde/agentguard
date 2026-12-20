"""Tamper-evident audit log.

Every event is one JSON line. Each line stores the SHA-256 of the previous line's
hash plus its own content, forming a hash chain: editing or deleting any past line
breaks verification for everything after it.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _digest(prev_hash: str, record: dict[str, Any]) -> str:
    body = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256((prev_hash + body).encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(self, path: str | os.PathLike[str] | None):
        self.path = Path(path) if path else None
        self._lock = threading.Lock()
        self._prev = GENESIS
        self._seq = 0
        if self.path and self.path.exists():
            for rec in read_records(self.path):
                self._prev = rec["hash"]
                self._seq = rec["seq"]
        self.memory: list[dict[str, Any]] = []  # handy for tests / the benchmark

    def write(self, event: str, **fields: Any) -> dict[str, Any]:
        with self._lock:
            self._seq += 1
            record = {"seq": self._seq, "ts": round(time.time(), 3), "event": event, **fields}
            record["prev"] = self._prev
            record["hash"] = _digest(self._prev, record)
            self._prev = record["hash"]
            self.memory.append(record)
            if self.path:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, ensure_ascii=False) + "\n")
            return record


def read_records(path: str | os.PathLike[str]) -> Iterator[dict[str, Any]]:
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                yield json.loads(line)


def verify(path: str | os.PathLike[str]) -> tuple[bool, str]:
    """Check the whole hash chain. Returns (ok, message)."""
    prev = GENESIS
    count = 0
    try:
        for count, rec in enumerate(read_records(path), start=1):
            claimed = rec.pop("hash", None)
            if rec.get("prev") != prev:
                return False, f"line {count}: chain broken (a previous line was edited or removed)"
            if _digest(prev, rec) != claimed:
                return False, f"line {count}: content was modified after it was written"
            prev = claimed
    except (json.JSONDecodeError, OSError) as exc:
        return False, f"could not read log: {exc}"
    return True, f"{count} records, chain intact"
