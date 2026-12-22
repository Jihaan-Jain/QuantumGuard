"""Append-only, hash-chained audit log with content-addressed evidence.

Each event carries the SHA-256 of the previous event, so editing, deleting or reordering any line breaks the chain
from that point on; `verify` reports where. Evidence (test output, diffs, scan results) is stored once under its own
SHA-256 and events reference the hash, so a report can prove exactly which bytes a decision was based on.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class AuditLog:
    def __init__(self, directory: Path):
        self.dir = directory
        self.path = directory / "audit.jsonl"
        self.evidence_dir = directory / "evidence"
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._head, self._seq = self._tail()

    def _tail(self) -> tuple[str, int]:
        if not self.path.exists():
            return GENESIS, 0
        last = None
        with self.path.open("rb") as fh:
            for line in fh:
                if line.strip():
                    last = line
        if last is None:
            return GENESIS, 0
        ev = json.loads(last)
        return ev["hash"], ev["seq"]

    def evidence(self, content: str | bytes) -> str:
        """Store evidence once, by content hash; returns the hash."""
        data = content.encode("utf-8") if isinstance(content, str) else content
        digest = hashlib.sha256(data).hexdigest()
        target = self.evidence_dir / digest
        if not target.exists():
            tmp = target.with_suffix(".tmp")
            tmp.write_bytes(data)
            os.replace(tmp, target)
        return digest

    def read_evidence(self, digest: str) -> bytes:
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError("not an evidence hash")
        data = (self.evidence_dir / digest).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"evidence {digest} was modified")
        return data

    def record(self, actor: str, action: str, detail: dict[str, Any] | None = None,
               evidence: dict[str, str] | None = None) -> dict[str, Any]:
        with self._lock:
            event = {
                "seq": self._seq + 1,
                "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                "actor": actor,
                "action": action,
                "detail": detail or {},
                "evidence": evidence or {},
                "prev": self._head,
            }
            event["hash"] = hashlib.sha256(_canonical(event)).hexdigest()
            with self.path.open("ab") as fh:
                fh.write(_canonical(event) + b"\n")
                fh.flush()
                os.fsync(fh.fileno())
            self._head, self._seq = event["hash"], event["seq"]
            return event

    @property
    def head(self) -> str:
        return self._head

    def events(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        return [json.loads(line) for line in self.path.read_bytes().splitlines() if line.strip()]


def verify(directory: Path) -> tuple[bool, int, str | None]:
    """(intact, events checked, first problem). Also checks every referenced evidence file."""
    log = AuditLog.__new__(AuditLog)
    log.dir, log.path, log.evidence_dir = directory, directory / "audit.jsonl", directory / "evidence"
    prev, n = GENESIS, 0
    if not log.path.exists():
        return True, 0, None
    for raw in log.path.read_bytes().splitlines():
        if not raw.strip():
            continue
        n += 1
        try:
            ev = json.loads(raw)
        except json.JSONDecodeError:
            return False, n, f"line {n}: not JSON"
        claimed = ev.pop("hash", None)
        if ev.get("prev") != prev:
            return False, n, f"event {n}: chain broken (prev does not match the previous event)"
        if ev.get("seq") != n:
            return False, n, f"event {n}: sequence number {ev.get('seq')} out of order"
        if hashlib.sha256(_canonical(ev)).hexdigest() != claimed:
            return False, n, f"event {n}: content does not match its hash"
        for name, digest in ev.get("evidence", {}).items():
            try:
                log.read_evidence(digest)
            except (OSError, ValueError) as e:
                return False, n, f"event {n}: evidence '{name}' {e}"
        prev = claimed
    return True, n, None
