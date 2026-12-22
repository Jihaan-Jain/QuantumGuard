"""Fetch the corpus at pinned commits. Repositories are untrusted: no hooks, no submodules, no LFS, no prompts."""
from __future__ import annotations

import json
import os
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SAFE_GIT = ["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=never",
            "-c", "advice.detachedHead=false"]
ENV = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"}


def _run(args: list[str], cwd: Path | None = None) -> str:
    return subprocess.run(args, cwd=cwd, env=ENV, check=True, capture_output=True, text=True, timeout=900).stdout


def fetch_one(repo: str, dest: Path, sha: str | None) -> tuple[str, str | None, str | None]:
    """Shallow-fetch one repo at `sha` (or default-branch HEAD). Returns (repo, sha, error)."""
    target = dest / repo.replace("/", "__")
    try:
        if not (target / ".git").exists():
            target.mkdir(parents=True, exist_ok=True)
            _run(SAFE_GIT + ["init", "-q"], target)
            _run(SAFE_GIT + ["remote", "add", "origin", f"https://github.com/{repo}.git"], target)
        ref = sha or "HEAD"
        _run(SAFE_GIT + ["fetch", "-q", "--depth", "1", "--no-recurse-submodules", "origin", ref], target)
        _run(SAFE_GIT + ["checkout", "-q", "--force", "FETCH_HEAD"], target)
        return repo, _run(["git", "rev-parse", "HEAD"], target).strip(), None
    except subprocess.CalledProcessError as e:
        return repo, None, (e.stderr or str(e)).strip()[-300:]
    except subprocess.TimeoutExpired:
        return repo, None, "timeout"


def fetch(manifest: Path, lock: Path, dest: Path, workers: int = 6) -> dict:
    repos = json.loads(manifest.read_text())["repositories"]
    pinned = json.loads(lock.read_text())["commits"] if lock.exists() else {}
    dest.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(workers) as ex:
        results = list(ex.map(lambda r: fetch_one(r["repo"], dest, pinned.get(r["repo"])), repos))
    commits = {r: s for r, s, e in results if s}
    errors = {r: e for r, s, e in results if e}
    lock.write_text(json.dumps({"commits": dict(sorted({**pinned, **commits}.items()))}, indent=1) + "\n")
    return {"fetched": len(commits), "errors": errors}


if __name__ == "__main__":
    base = Path(__file__).resolve().parents[2]
    print(json.dumps(fetch(base / "corpus/manifest.json", base / "corpus/corpus.lock.json", base / "data/repos"),
                     indent=1))
