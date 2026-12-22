"""Build the dataset by running the discovery engine over the corpus.

Labelled examples: active call sites whose algorithm comes from an ARGUMENT and was statically resolved
(LITERAL / CONSTANT). The label is what the deterministic rules resolved; features hide it (features.py).
Unlabelled pool: the same kind of call site where the argument is dynamic (UNRESOLVED) - the model's real job.

Sites where the API itself fixes the algorithm (hashlib.md5, rsa.generate_private_key) are excluded:
predicting them is trivial and would inflate scores.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from quantumguard_discovery.engine import scan

from .features import label_group, site_from_source, to_text

ARGUMENT_APIS_PY = {"hashlib.new", "hashlib.pbkdf2_hmac", "hmac.new", "hmac.digest", "jwt.encode", "jwt.decode",
                    "jose.jwt.encode", "jose.jwt.decode", "ssl.SSLContext"}


def argument_driven(f) -> bool:
    if f.usage_kind.value != "ACTIVE_USAGE" or f.context.value == "COMMENT":
        return False
    if f.rule_id.startswith("java.jca."):
        return True
    return f.language == "python" and f.api in ARGUMENT_APIS_PY and not any("library default" in n for n in f.notes)


def _repo_rows(args: tuple[str, str, Path]) -> tuple[list[dict], Counter]:
    repo, sha, root = args
    rows, stats = [], Counter()
    if not root.exists():
        stats["missing_repo"] += 1
        return rows, stats
    report = scan(root)
    stats["scan_errors"] += len(report.errors)
    sites: dict[tuple[str, int], list] = {}
    for f in report.findings:
        if argument_driven(f):
            sites.setdefault((f.path, f.line), []).append(f)
    cache: dict[str, list[str]] = {}
    for (path, line), fs in sorted(sites.items()):
        if path not in cache:
            cache[path] = (root / path).read_text(encoding="utf-8", errors="replace").splitlines()
        f = fs[0]
        site = site_from_source(f.language, f.api or "", path, f.symbol, cache[path], line)
        base = {"repo": repo, "commit": sha, "path": path, "line": line, "language": f.language,
                "api": f.api, "context": f.context.value, "text": to_text(site), "site": site.__dict__}
        if f.resolution.value == "UNRESOLVED":
            rows.append({**base, "label": None, "split": "unresolved", "evidence": f.evidence})
            stats["unresolved"] += 1
            continue
        groups = {label_group(x.algorithm) for x in fs}
        if len(groups) != 1 or None in groups:       # multi-algorithm sites (jwt.decode lists) are ambiguous
            stats["skipped_multi_or_unknown"] += 1
            continue
        rows.append({**base, "label": groups.pop(), "algorithm": f.algorithm, "resolution": f.resolution.value,
                     "split": "labelled", "evidence": f.evidence})
        stats["labelled"] += 1
    return rows, stats


def build(repos_dir: Path, lock: Path, out: Path, workers: int = 4) -> dict:
    commits = json.loads(lock.read_text())["commits"]
    jobs = [(repo, sha, repos_dir / repo.replace("/", "__")) for repo, sha in sorted(commits.items())]
    rows, stats = [], Counter()
    with ProcessPoolExecutor(workers) as ex:      # engine memory is bounded per file, so this is safe
        for r, s in ex.map(_repo_rows, jobs):
            rows.extend(r)
            stats.update(s)
    # de-duplicate identical (text, label) pairs: vendored/copied code must not leak across CV folds
    seen, deduped = set(), []
    for r in rows:
        key = hashlib.sha256(f"{r['label']}|{r['text']}".encode()).hexdigest()
        if key in seen:
            stats["duplicates_removed"] += 1
            continue
        seen.add(key)
        deduped.append(r)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w") as fh:
        for r in deduped:
            fh.write(json.dumps(r) + "\n")
    labelled = [r for r in deduped if r["split"] == "labelled"]
    return {"stats": dict(stats), "labelled": len(labelled),
            "unresolved": sum(r["split"] == "unresolved" for r in deduped),
            "by_label": dict(Counter(r["label"] for r in labelled).most_common()),
            "by_language": dict(Counter(r["language"] for r in labelled)),
            "repos_with_examples": len({r["repo"] for r in labelled})}


def load(path: Path) -> list[dict]:
    return [json.loads(l) for l in path.read_text().splitlines() if l.strip()]
