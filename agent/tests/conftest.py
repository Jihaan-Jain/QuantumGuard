from __future__ import annotations

import shutil
from pathlib import Path

import pytest

SAMPLES = Path(__file__).resolve().parents[2] / "samples"
LEDGER = SAMPLES / "ledger-service-java"


@pytest.fixture
def ledger(tmp_path) -> Path:
    dst = tmp_path / "ledger"
    shutil.copytree(LEDGER, dst)
    return dst


def write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return root
