"""Evaluate scanner output against a hand-written ground-truth file.

Ground truth locates each expected finding by a unique source substring (`contains`), not by
line number, so it is written independently of scanner output and survives edits to fixtures.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .engine import ScanReport
from .models import Finding

MATCH_ATTRS = ("algorithm", "key_size", "curve", "context", "operation", "resolution", "library",
               "quantum_status", "padding", "hash", "mode", "parameter_set", "raw_algorithm")
DEFAULT_SCOPE = ["ACTIVE_USAGE", "CONFIGURATION", "CERTIFICATE", "KEY_MATERIAL", "DEPENDENCY_DECLARED", "COMMENT"]


@dataclass
class EvalResult:
    true_positives: int = 0
    false_positives: list[dict] = field(default_factory=list)
    false_negatives: list[dict] = field(default_factory=list)
    attribute_mismatches: list[dict] = field(default_factory=list)

    @property
    def precision(self) -> float:
        d = self.true_positives + len(self.false_positives)
        return self.true_positives / d if d else 1.0

    @property
    def recall(self) -> float:
        d = self.true_positives + len(self.false_negatives)
        return self.true_positives / d if d else 1.0

    def to_dict(self) -> dict[str, Any]:
        p, r = self.precision, self.recall
        return {"precision": round(p, 4), "recall": round(r, 4),
                "f1": round(2 * p * r / (p + r), 4) if p + r else 0.0,
                "true_positives": self.true_positives, "false_positives": self.false_positives,
                "false_negatives": self.false_negatives, "attribute_mismatches": self.attribute_mismatches}


def _locate(root: Path, exp: dict) -> int:
    lines = (root / exp["path"]).read_text().splitlines()
    hits = [i for i, l in enumerate(lines, 1) if exp["contains"] in l]
    occ = exp.get("occurrence", 1)
    if len(hits) < occ:
        raise ValueError(f"ground truth substring not found: {exp['path']}: {exp['contains']!r}")
    if len(hits) > 1 and "occurrence" not in exp:
        raise ValueError(f"ground truth substring ambiguous ({len(hits)} hits): {exp['path']}: {exp['contains']!r}")
    return hits[occ - 1]


def _val(f: Finding, attr: str) -> Any:
    v = getattr(f, attr)
    return v.value if hasattr(v, "value") else v


def evaluate(report: ScanReport, truth: dict, root: Path) -> EvalResult:
    scope = set(truth.get("scope", DEFAULT_SCOPE))
    found = [f for f in report.findings if f.usage_kind.value in scope]
    used: set[str] = set()
    res = EvalResult()
    for exp in truth["expected"]:
        line = _locate(root, exp)
        cands = [f for f in found if f.id not in used and f.path == exp["path"] and f.line == line
                 and f.usage_kind.value == exp["usage_kind"] and f.algorithm == exp.get("algorithm")
                 and (exp.get("raw_algorithm") is None or f.raw_algorithm == exp["raw_algorithm"])]
        if not cands:
            res.false_negatives.append({**exp, "line": line})
            continue
        f = cands[0]
        used.add(f.id)
        diffs = {a: {"expected": exp[a], "actual": _val(f, a)} for a in MATCH_ATTRS
                 if a in exp and exp[a] != _val(f, a)}
        if diffs:
            res.attribute_mismatches.append({"path": f.path, "line": f.line, "diffs": diffs})
            res.false_negatives.append({**exp, "line": line})
            res.false_positives.append({"path": f.path, "line": f.line, "label": f.label})
        else:
            res.true_positives += 1
    for f in found:
        if f.id not in used and not any(fp["path"] == f.path and fp["line"] == f.line for fp in res.false_positives):
            res.false_positives.append({"path": f.path, "line": f.line, "label": f.label,
                                        "usage_kind": f.usage_kind.value, "evidence": f.evidence})
    return res
