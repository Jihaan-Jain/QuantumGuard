"""Apply the model to unresolved findings in a qg report.

Adds `ml_suggestion` to eligible UNRESOLVED findings. It never changes algorithm, quantum_status, resolution or
confidence: the deterministic result stays authoritative and the suggestion is a review hint (D-003).
"""
from __future__ import annotations

from pathlib import Path

import joblib

from .features import QUANTUM_VULNERABLE_GROUPS, site_from_source, to_text
from .train import constrain_to_api


class Suggester:
    def __init__(self, model_path: Path):
        bundle = joblib.load(model_path)   # only load model files this project produced (pickle)
        self.pipeline = bundle["pipeline"]
        self.meta = bundle["meta"]

    def predict_text(self, text: str, api: str | None = None) -> dict:
        classes = [str(c) for c in self.pipeline.classes_]
        proba = self.pipeline.predict_proba([text])
        if api and self.meta.get("api_groups"):
            proba = constrain_to_api(proba, [api], self.meta["api_groups"], classes)
        proba = proba[0]
        order = proba.argsort()[::-1]
        best = classes[order[0]]
        return {"group": str(best), "probability": round(float(proba[order[0]]), 4),
                "quantum_vulnerable_public_key": best in QUANTUM_VULNERABLE_GROUPS,
                "alternatives": [{"group": str(classes[i]), "probability": round(float(proba[i]), 4)}
                                 for i in order[1:3]],
                "model_version": self.meta["model_version"]}


def _eligible(f: dict) -> bool:
    if f.get("usage_kind") != "ACTIVE_USAGE" or f.get("resolution") != "UNRESOLVED":
        return False
    rule = f.get("rule_id", "")
    from .dataset import ARGUMENT_APIS_PY
    return rule.startswith("java.jca.") or (f.get("language") == "python" and f.get("api") in ARGUMENT_APIS_PY)


def annotate_report(report: dict, repo: Path, sug: Suggester, min_probability: float = 0.5) -> dict:
    root = repo.resolve()
    cache: dict[str, list[str]] = {}
    candidates = suggestions = 0
    for f in report.get("findings", []):
        if not _eligible(f):
            continue
        candidates += 1
        src = (root / f["path"]).resolve()
        if not src.is_relative_to(root) or not src.is_file():   # report paths are data: stay inside the repo
            continue
        if f["path"] not in cache:
            cache[f["path"]] = src.read_text(encoding="utf-8", errors="replace").splitlines()
        site = site_from_source(f["language"], f.get("api", ""), f["path"], f.get("symbol"), cache[f["path"]],
                                f["line"])
        s = sug.predict_text(to_text(site), f.get("api"))
        if s["probability"] >= min_probability:
            f["ml_suggestion"] = s
            suggestions += 1
    report["ml"] = {"model_version": sug.meta["model_version"], "candidates": candidates,
                    "suggestions": suggestions, "min_probability": min_probability}
    return report
