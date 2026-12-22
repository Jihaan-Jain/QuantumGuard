"""Train and evaluate the masked-algorithm classifier.

Protocol
- StratifiedGroupKFold by REPOSITORY: no repository contributes to both training and test in a fold.
- Model selection (C) by an inner grouped CV on the training fold only.
- Baseline: "API prior" - the most frequent algorithm group for the same API in the training fold.
  The model is only useful if it beats this.
- Reported on pooled out-of-fold predictions: accuracy, macro/weighted F1, per-class report, confusion matrix,
  derived "quantum-vulnerable public key" precision/recall, calibration (ECE, Brier), selective accuracy.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import Pipeline

from . import __version__
from .features import QUANTUM_VULNERABLE_GROUPS, Site, to_text

C_GRID = (0.3, 1.0, 3.0, 10.0)
THRESHOLDS = (0.0, 0.5, 0.6, 0.7, 0.8, 0.9)
SEED = 13

ABLATIONS = {
    "full": {},
    "no_call_line_identifiers": {"use_call": False},
    "no_context_window": {"use_context": False},
    "no_imports": {"use_imports": False},
    "no_symbol_and_path": {"use_symbol": False, "use_path": False},
    "api_only": {"use_call": False, "use_context": False, "use_imports": False, "use_symbol": False,
                 "use_path": False},
}


def split_tokens(s: str) -> list[str]:
    return s.split()


def make_pipeline(c: float) -> Pipeline:
    return Pipeline([
        ("tfidf", TfidfVectorizer(tokenizer=split_tokens, token_pattern=None, lowercase=False,
                                  sublinear_tf=True, min_df=2)),
        ("clf", LogisticRegression(alpha=1.0 / c, max_iter=3000, class_weight="balanced")),  # alpha = 1/C
    ])


def _texts(rows: list[dict], toggles: dict) -> list[str]:
    return [to_text(Site(**r["site"]), **toggles) if toggles else r["text"] for r in rows]


def _choose_c(texts, y, groups) -> float:
    if len(set(groups)) < 3:
        return 1.0
    inner = StratifiedGroupKFold(n_splits=3, shuffle=True, random_state=SEED)
    scores = {}
    for c in C_GRID:
        fold = []
        for tr, te in inner.split(texts, y, groups):
            m = make_pipeline(c).fit([texts[i] for i in tr], y[tr])
            fold.append(f1_score(y[te], m.predict([texts[i] for i in te]), average="macro", zero_division=0))
        scores[c] = float(np.mean(fold))
    return max(scores, key=scores.get)


def _ece(conf: np.ndarray, correct: np.ndarray, bins: int = 10) -> float:
    edges = np.linspace(0, 1, bins + 1)
    total = 0.0
    for lo, hi in zip(edges[:-1], edges[1:]):
        m = (conf > lo) & (conf <= hi)
        if m.any():
            total += m.mean() * abs(correct[m].mean() - conf[m].mean())
    return float(total)


def api_groups(rows: list[dict]) -> dict[str, list[str]]:
    seen = defaultdict(set)
    for r in rows:
        seen[r["api"]].add(r["label"])
    return {k: sorted(v) for k, v in seen.items()}


def constrain_to_api(proba: np.ndarray, apis, allowed: dict[str, list[str]], labels: list[str]) -> np.ndarray:
    """Zero groups never observed with this API (e.g. Mac.getInstance can't be a hash) and renormalise.
    APIs unseen in training are left unconstrained."""
    out = proba.copy()
    for row, api in enumerate(apis):
        ok = allowed.get(api)
        if ok:
            mask = np.array([lab in ok for lab in labels])
            if out[row, mask].sum() > 0:
                out[row, ~mask] = 0.0
                out[row] /= out[row].sum()
    return out


def cross_validate(rows: list[dict], toggles: dict | None = None, n_splits: int = 5,
                   constrain: bool = True) -> dict:
    toggles = toggles or {}
    texts = _texts(rows, toggles)
    y = np.array([r["label"] for r in rows])
    groups = np.array([r["repo"] for r in rows])
    apis = np.array([r["api"] for r in rows])
    labels = sorted(set(y))
    oof_pred = np.empty(len(rows), dtype=object)
    oof_base = np.empty(len(rows), dtype=object)
    oof_proba = np.zeros((len(rows), len(labels)))
    fold_f1, fold_base_f1, chosen_c = [], [], []
    outer = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=SEED)
    for tr, te in outer.split(texts, y, groups):
        tr_texts = [texts[i] for i in tr]
        c = _choose_c(tr_texts, y[tr], groups[tr])
        chosen_c.append(c)
        model = make_pipeline(c).fit(tr_texts, y[tr])
        te_texts = [texts[i] for i in te]
        proba = model.predict_proba(te_texts)
        full = np.zeros((len(te), len(labels)))
        for j, cls in enumerate(model.classes_):
            full[:, labels.index(cls)] = proba[:, j]
        if constrain:   # allowed groups per API come from the TRAINING fold only
            full = constrain_to_api(full, apis[te], api_groups([rows[i] for i in tr]), labels)
        oof_proba[te] = full
        oof_pred[te] = np.array(labels, dtype=object)[full.argmax(axis=1)]
        # baseline: majority label per API in this training fold
        prior = defaultdict(Counter)
        for i in tr:
            prior[apis[i]][y[i]] += 1
        majority = Counter(y[tr]).most_common(1)[0][0]
        oof_base[te] = [prior[apis[i]].most_common(1)[0][0] if prior[apis[i]] else majority for i in te]
        fold_f1.append(f1_score(y[te], oof_pred[te], average="macro", zero_division=0))
        fold_base_f1.append(f1_score(y[te], oof_base[te], average="macro", zero_division=0))

    conf = oof_proba.max(axis=1)
    correct = (oof_pred == y)
    onehot = np.array([[1.0 if l == t else 0.0 for l in labels] for t in y])
    vuln_true = np.isin(y, list(QUANTUM_VULNERABLE_GROUPS))
    vuln_pred = np.isin(oof_pred.astype(str), list(QUANTUM_VULNERABLE_GROUPS))
    tp = int((vuln_true & vuln_pred).sum())
    selective = []
    for t in THRESHOLDS:
        keep = conf >= t
        selective.append({"threshold": t, "coverage": round(float(keep.mean()), 4),
                          "accuracy": round(float(correct[keep].mean()), 4) if keep.any() else None})
    by_lang = {}
    for lang in sorted({r["language"] for r in rows}):
        m = np.array([r["language"] == lang for r in rows])
        by_lang[lang] = {"n": int(m.sum()), "model_accuracy": round(float(correct[m].mean()), 4),
                         "baseline_accuracy": round(float((oof_base[m] == y[m]).mean()), 4)}
    return {
        "n": len(rows), "repos": int(len(set(groups))), "labels": labels,
        "model": {
            "accuracy": round(accuracy_score(y, oof_pred.astype(str)), 4),
            "macro_f1": round(f1_score(y, oof_pred.astype(str), average="macro", zero_division=0), 4),
            "weighted_f1": round(f1_score(y, oof_pred.astype(str), average="weighted", zero_division=0), 4),
            "macro_f1_fold_mean": round(float(np.mean(fold_f1)), 4),
            "macro_f1_fold_std": round(float(np.std(fold_f1)), 4),
        },
        "baseline_api_prior": {
            "accuracy": round(accuracy_score(y, oof_base.astype(str)), 4),
            "macro_f1": round(f1_score(y, oof_base.astype(str), average="macro", zero_division=0), 4),
            "macro_f1_fold_mean": round(float(np.mean(fold_base_f1)), 4),
        },
        "quantum_vulnerable_pk": {
            "precision": round(tp / max(int(vuln_pred.sum()), 1), 4),
            "recall": round(tp / max(int(vuln_true.sum()), 1), 4),
            "support": int(vuln_true.sum()),
        },
        "calibration": {"ece": round(_ece(conf, correct), 4),
                        "brier": round(float(((oof_proba - onehot) ** 2).sum(axis=1).mean()), 4)},
        "selective": selective,
        "by_language": by_lang,
        "chosen_c_per_fold": chosen_c,
        "per_class": classification_report(y, oof_pred.astype(str), output_dict=True, zero_division=0),
        "confusion_matrix": {"labels": labels,
                             "matrix": confusion_matrix(y, oof_pred.astype(str), labels=labels).tolist()},
    }


def top_features(model: Pipeline, k: int = 8) -> dict[str, list[str]]:
    vocab = np.array(model.named_steps["tfidf"].get_feature_names_out())
    coef = model.named_steps["clf"].coef_
    return {cls: vocab[np.argsort(coef[i])[::-1][:k]].tolist() for i, cls in enumerate(model.named_steps["clf"].classes_)}


def train_final(rows: list[dict], out: Path, cv: dict) -> dict:
    texts = [r["text"] for r in rows]
    y = np.array([r["label"] for r in rows])
    c = Counter(cv["chosen_c_per_fold"]).most_common(1)[0][0]
    model = make_pipeline(c).fit(texts, y)
    data_hash = hashlib.sha256("\n".join(sorted(texts)).encode()).hexdigest()[:16]
    meta = {"model_version": f"{__version__}+{data_hash}", "trained_at": datetime.now(timezone.utc).isoformat(
        timespec="seconds"), "n_examples": len(rows), "classes": sorted(set(y)), "C": c,
        "cv_macro_f1": cv["model"]["macro_f1"], "cv_accuracy": cv["model"]["accuracy"],
        "api_groups": api_groups(rows)}
    out.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"pipeline": model, "meta": meta}, out)
    return {"meta": meta, "top_features": top_features(model)}
