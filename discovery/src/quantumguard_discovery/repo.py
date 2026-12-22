"""Safe repository traversal. Repository content is untrusted: we only read bytes, never execute."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from .models import CodeContext, SkippedFile

IGNORED_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "target", "build", "dist", "out", ".gradle", ".idea",
    ".vscode", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache", "site-packages",
}

SOURCE_KINDS = {
    ".java": "java",
    ".py": "python",
    ".properties": "config",
    ".yml": "config",
    ".yaml": "config",
    ".conf": "config",
    ".pem": "keymaterial",
    ".crt": "keymaterial",
    ".cer": "keymaterial",
    ".key": "keymaterial",
    ".pub": "keymaterial",
    ".der": "keymaterial",
    ".jks": "keystore",
    ".p12": "keystore",
    ".pfx": "keystore",
    ".keystore": "keystore",
}
BUILD_FILES = {"pom.xml", "build.gradle", "build.gradle.kts", "pyproject.toml"}
REQUIREMENTS_RE = re.compile(r"^requirements.*\.txt$")
BINARY_KINDS = {"keymaterial", "keystore"}

_TEST_DIRS = {"test", "tests", "testing", "__tests__", "it", "testfixtures"}
_EXAMPLE_DIRS = {"example", "examples", "demo", "demos", "sample", "samples"}
_TEST_FILE = re.compile(r"(^test_.*\.py$)|(.*_test\.py$)|(^conftest\.py$)|(.*(Test|Tests|IT|TestCase)\.java$)")


@dataclass
class RepoFile:
    abs_path: Path
    rel_path: str      # POSIX, relative to repo root
    kind: str          # java | python | config | keymaterial | keystore | build


def classify_context(rel_path: str) -> CodeContext:
    p = PurePosixPath(rel_path)
    dirs = {d.lower() for d in p.parts[:-1]}
    if dirs & _TEST_DIRS or _TEST_FILE.match(p.name):
        return CodeContext.TEST
    if dirs & _EXAMPLE_DIRS:
        return CodeContext.EXAMPLE
    return CodeContext.MAIN


def file_kind(name: str) -> str | None:
    if name in BUILD_FILES or REQUIREMENTS_RE.match(name):
        return "build"
    return SOURCE_KINDS.get(Path(name).suffix.lower())


def walk(root: Path, max_bytes: int) -> tuple[list[RepoFile], list[SkippedFile]]:
    """Yield candidate files under root. Never follows symlinks (prevents escaping the repo)."""
    root = root.resolve()
    files: list[RepoFile] = []
    skipped: list[SkippedFile] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dpath = Path(dirpath)
        keep = []
        for d in sorted(dirnames):
            full = dpath / d
            if d in IGNORED_DIRS:
                continue
            if full.is_symlink():
                skipped.append(SkippedFile(_rel(root, full), "symlink not followed"))
                continue
            keep.append(d)
        dirnames[:] = keep
        for name in sorted(filenames):
            full = dpath / name
            rel = _rel(root, full)
            kind = file_kind(name)
            if kind is None:
                continue
            if full.is_symlink():
                skipped.append(SkippedFile(rel, "symlink not followed"))
                continue
            try:
                size = full.stat().st_size
            except OSError as e:
                skipped.append(SkippedFile(rel, f"stat failed: {e.strerror}"))
                continue
            if size > max_bytes:
                skipped.append(SkippedFile(rel, f"file larger than {max_bytes} bytes"))
                continue
            files.append(RepoFile(full, rel, kind))
    return files, skipped


def read_text(f: RepoFile) -> str | None:
    """Read a text file; None if it looks binary."""
    data = f.abs_path.read_bytes()
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def _rel(root: Path, p: Path) -> str:
    return p.relative_to(root).as_posix()
