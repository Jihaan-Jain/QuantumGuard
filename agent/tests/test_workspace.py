import os
import subprocess

import pytest

from quantumguard_agent.workspace import MAX_FILE_BYTES, Workspace
from conftest import write


def test_copy_skips_symlinks_git_and_oversized_files(tmp_path):
    src = write(tmp_path / "src", {"A.java": "class A {}", "big.bin": ""})
    (src / "big.bin").write_bytes(b"0" * (MAX_FILE_BYTES + 1))
    os.symlink("/etc/passwd", src / "passwd")
    os.symlink("/etc", src / "etc-dir")
    ws, stats = Workspace.create(src, tmp_path / "ws", "qg/test")
    assert sorted(p.name for p in ws.repo.iterdir() if p.name != ".git") == ["A.java"]
    assert any("passwd" in s for s in stats.skipped) and any("etc-dir" in s for s in stats.skipped)
    assert any("big.bin" in s for s in stats.skipped)


def test_the_source_repositorys_git_hooks_and_config_never_run(tmp_path):
    src = tmp_path / "src"
    write(src, {"A.java": "class A {}"})
    subprocess.run(["git", "init", "-q"], cwd=src, check=True)
    marker = tmp_path / "pwned"
    for hook in ("post-commit", "pre-commit", "post-checkout", "reference-transaction"):
        h = src / ".git" / "hooks" / hook
        h.write_text(f"#!/bin/sh\ntouch {marker}\n")
        h.chmod(0o755)
    (src / ".git" / "config").write_text(f"[core]\n\tfsmonitor = touch {marker}\n\thooksPath = .git/hooks\n")
    ws, _ = Workspace.create(src, tmp_path / "ws", "qg/test")
    (ws.repo / "A.java").write_text("class A { }")
    ws.commit_all("change")
    ws.diff()
    assert not marker.exists()
    assert not (ws.repo / ".git" / "hooks" / "post-commit").exists()   # the copy got a fresh .git


def test_baseline_commit_and_branch(tmp_path):
    src = write(tmp_path / "src", {"A.java": "class A {}"})
    ws, stats = Workspace.create(src, tmp_path / "ws", "qg/test")
    assert ws.git("rev-parse", "--abbrev-ref", "HEAD").strip() == "qg/test"
    assert stats.tree_sha256 in ws.git("log", "-1", "--format=%s", "baseline")
    assert ws.commit_all("nothing changed") is None


def test_refuses_an_existing_workspace(tmp_path):
    src = write(tmp_path / "src", {"A.java": "class A {}"})
    Workspace.create(src, tmp_path / "ws", "b")
    with pytest.raises(Exception, match="already exists"):
        Workspace.create(src, tmp_path / "ws", "b")
