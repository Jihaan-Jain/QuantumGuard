"""Scan orchestration: walk the repo, dispatch per file type, correlate, summarise."""
from __future__ import annotations

import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .inventory import build_inventory
from .models import Finding, ScanError, SkippedFile, UsageKind
from .repo import BINARY_KINDS, classify_context, read_text, walk
from .scanners.config import ConfigScanner
from .scanners.dependencies import JAVA_LIBS, PY_LIBS, DependencyScanner
from .scanners.java import JavaScanner
from .scanners.keymaterial import KeyMaterialScanner
from .scanners.python import PythonScanner

DEFAULT_MAX_BYTES = 1_000_000


@dataclass
class ScanReport:
    repository: str
    scanner_version: str
    started_at: str
    duration_ms: int
    files_scanned: int
    findings: list[Finding]
    skipped: list[SkippedFile] = field(default_factory=list)
    errors: list[ScanError] = field(default_factory=list)
    project: dict[str, list[str]] = field(default_factory=lambda: {"components": [], "dependencies": []})

    def summary(self) -> dict[str, Any]:
        active = [f for f in self.findings
                  if f.usage_kind not in (UsageKind.COMMENT, UsageKind.IMPORT, UsageKind.DEPENDENCY_DECLARED)]
        return {
            "total_findings": len(self.findings),
            "by_usage_kind": dict(Counter(f.usage_kind.value for f in self.findings)),
            "by_quantum_status": dict(Counter(f.quantum_status.value for f in active)),
            "by_algorithm": dict(Counter(f.algorithm for f in active if f.algorithm)),
            "by_context": dict(Counter(f.context.value for f in active)),
            "needs_review": sum(1 for f in self.findings if f.needs_review),
            "quantum_vulnerable_main_code": sum(
                1 for f in active if f.quantum_status.value == "QUANTUM_VULNERABLE" and f.context.value == "MAIN"),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "repository": self.repository,
            "scanner": {"name": "quantumguard-discovery", "version": self.scanner_version},
            "started_at": self.started_at,
            "duration_ms": self.duration_ms,
            "files_scanned": self.files_scanned,
            "summary": self.summary(),
            "project": self.project,
            "findings": [f.to_dict() for f in self.findings],
            "skipped": [s.__dict__ for s in self.skipped],
            "errors": [e.__dict__ for e in self.errors],
        }


def scan(root: str | Path, max_bytes: int = DEFAULT_MAX_BYTES) -> ScanReport:
    root = Path(root)
    if not root.is_dir():
        raise NotADirectoryError(f"not a directory: {root}")
    t0 = time.monotonic()
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    files, skipped = walk(root, max_bytes)
    errors: list[ScanError] = []
    findings: list[Finding] = []

    java = JavaScanner()
    texts: dict[str, str] = {}
    for f in files:
        if f.kind in BINARY_KINDS:
            continue
        text = read_text(f)
        if text is None:
            skipped.append(SkippedFile(f.rel_path, "binary content"))
            continue
        texts[f.rel_path] = text
        if f.kind == "java":
            try:
                java.index(f, text)
            except Exception as e:  # noqa: BLE001 - one bad file must not stop the scan
                errors.append(ScanError(f.rel_path, f"index failed: {type(e).__name__}: {e}"))

    scanners = {"java": java, "python": PythonScanner(), "config": ConfigScanner(), "build": DependencyScanner()}
    keymat = KeyMaterialScanner()
    scanned = 0
    for f in files:
        ctx = classify_context(f.rel_path)
        try:
            if f.kind in BINARY_KINDS:
                findings.extend(keymat.scan(f, f.abs_path.read_bytes(), ctx))
            elif f.rel_path in texts:
                findings.extend(scanners[f.kind].scan(f, texts[f.rel_path], ctx))
            else:
                continue
            scanned += 1
        except SyntaxError as e:
            errors.append(ScanError(f.rel_path, f"syntax error line {e.lineno}: {e.msg}"))
        except Exception as e:  # noqa: BLE001
            errors.append(ScanError(f.rel_path, f"{type(e).__name__}: {e}"))

    for f in findings:
        f.finalize()
    _correlate_dependencies(findings)
    findings.sort(key=lambda x: (x.path, x.line, x.column, x.rule_id))
    return ScanReport(
        repository=root.resolve().name, scanner_version=__version__, started_at=started,
        duration_ms=int((time.monotonic() - t0) * 1000), files_scanned=scanned,
        findings=findings, skipped=skipped, errors=errors, project=build_inventory(files, texts),
    )


def _correlate_dependencies(findings: list[Finding]) -> None:
    """Annotate each declared crypto dependency with whether any source file imports it."""
    imports = [(f.path, f.api or "") for f in findings if f.usage_kind == UsageKind.IMPORT]
    libs = {**JAVA_LIBS, **PY_LIBS}
    by_name = {lib.name: lib for lib in libs.values()}
    for f in findings:
        if f.usage_kind != UsageKind.DEPENDENCY_DECLARED:
            continue
        lib = by_name.get(f.api or "")
        if lib is None:
            continue
        files = {path for path, imp in imports for part in imp.split(", ") if part.startswith(lib.import_prefixes)}
        if files:
            f.notes.append(f"imported in {len(files)} file(s)")
        else:
            f.notes.append("declared but no import found in scanned sources (possibly transitive or unused)")
            f.needs_review = True
