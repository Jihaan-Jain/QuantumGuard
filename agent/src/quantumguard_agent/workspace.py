"""Isolated workspaces.

The source repository is never touched and git is never run against its own `.git`: a hostile repository can carry
hooks, `fsmonitor` or `core.sshCommand` settings that execute on ordinary git commands. Instead the agent copies
regular files only (no symlinks, no `.git`, size limits) into a fresh directory, initialises a new git repository
there with a locked-down environment, commits the copy as a baseline and works on a branch. The deliverable is a
plain patch against that baseline.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import stat
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

MAX_FILES = 50_000
MAX_FILE_BYTES = 10 * 1024 * 1024
MAX_TOTAL_BYTES = 500 * 1024 * 1024
AGENT_NAME = "QuantumGuard Agent"
AGENT_EMAIL = "agent@quantumguard.invalid"
SKIP_DIRS = {".git", ".hg", ".svn", "target", "build", "node_modules", ".venv", "venv", "__pycache__", ".gradle",
             ".idea", ".pytest_cache"}


class WorkspaceError(RuntimeError):
    pass


@dataclass
class CopyStats:
    files: int = 0
    bytes: int = 0
    skipped: list[str] = field(default_factory=list)
    tree_sha256: str = ""


def _git_env(home: Path) -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),                    # no user ~/.gitconfig
        "GIT_CONFIG_NOSYSTEM": "1",           # no /etc/gitconfig
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_AUTHOR_NAME": AGENT_NAME, "GIT_AUTHOR_EMAIL": AGENT_EMAIL,
        "GIT_COMMITTER_NAME": AGENT_NAME, "GIT_COMMITTER_EMAIL": AGENT_EMAIL,
        "LC_ALL": "C",
    }


class Workspace:
    def __init__(self, path: Path):
        self.path = path
        self.repo = path / "repo"
        self._home = path / "home"

    def git(self, *args: str, check: bool = True) -> str:
        cmd = ["git", "-c", "core.hooksPath=" + os.devnull, "-c", "core.fsmonitor=false", "-c", "core.autocrlf=false",
               "-c", "commit.gpgsign=false", "-c", "protocol.allow=never", *args]
        r = subprocess.run(cmd, cwd=self.repo, env=_git_env(self._home), capture_output=True, text=True, timeout=120)
        if check and r.returncode != 0:
            raise WorkspaceError(f"git {args[0]} failed: {r.stderr.strip()[:500]}")
        return r.stdout

    @classmethod
    def create(cls, source: Path, path: Path, branch: str) -> tuple["Workspace", CopyStats]:
        source = source.resolve()
        if not source.is_dir():
            raise WorkspaceError(f"not a directory: {source}")
        if path.exists():
            raise WorkspaceError(f"workspace already exists: {path}")
        ws = cls(path)
        ws._home.mkdir(parents=True)
        stats = _copy_tree(source, ws.repo)
        ws.git("init", "-q", "-b", "baseline")
        ws.git("add", "-A")
        ws.git("commit", "-q", "--allow-empty", "-m", f"baseline: copy of the source tree (sha256 {stats.tree_sha256})")
        ws.git("checkout", "-q", "-b", branch)
        return ws, stats

    def head(self) -> str:
        return self.git("rev-parse", "HEAD").strip()

    def commit_all(self, message: str) -> str | None:
        self.git("add", "-A")
        if not self.git("status", "--porcelain").strip():
            return None
        self.git("commit", "-q", "-m", message)
        return self.head()

    def diff(self, base: str = "baseline", head: str = "HEAD") -> str:
        return self.git("diff", "--no-color", "--no-ext-diff", f"{base}..{head}")

    def reset_to(self, rev: str) -> None:
        self.git("reset", "-q", "--hard", rev)
        self.git("clean", "-qfdx")

    def export_copy(self, target: Path) -> Path:
        """A scratch copy for the sandbox: tests may write anywhere in it without touching the workspace."""
        if target.exists():
            shutil.rmtree(target)
        shutil.copytree(self.repo, target, ignore=shutil.ignore_patterns(".git"), symlinks=False)
        return target


def _copy_tree(src: Path, dst: Path) -> CopyStats:
    stats = CopyStats()
    h = hashlib.sha256()
    dst.mkdir(parents=True)
    for root, dirs, files in os.walk(src, followlinks=False):
        rel_root = Path(root).relative_to(src)
        keep = []
        for d in sorted(dirs):
            p = Path(root) / d
            if d in SKIP_DIRS or p.is_symlink():
                stats.skipped.append(f"{rel_root / d}/ ({'symlink' if p.is_symlink() else 'excluded directory'})")
            else:
                keep.append(d)
        dirs[:] = keep
        for name in sorted(files):
            p = Path(root) / name
            rel = rel_root / name
            st = p.lstat()
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                stats.skipped.append(f"{rel} (not a regular file)")
                continue
            if st.st_size > MAX_FILE_BYTES:
                stats.skipped.append(f"{rel} (larger than {MAX_FILE_BYTES} bytes)")
                continue
            stats.files += 1
            stats.bytes += st.st_size
            if stats.files > MAX_FILES or stats.bytes > MAX_TOTAL_BYTES:
                raise WorkspaceError("repository exceeds the workspace limits")
            target = dst / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            data = p.read_bytes()
            target.write_bytes(data)
            h.update(str(rel).encode() + b"\0" + hashlib.sha256(data).digest())
    stats.tree_sha256 = h.hexdigest()
    return stats
