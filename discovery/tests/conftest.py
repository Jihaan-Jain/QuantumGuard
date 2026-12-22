from pathlib import Path

import pytest

from quantumguard_discovery.engine import scan

ROOT = Path(__file__).resolve().parents[2]
SAMPLES = ROOT / "samples"
GROUND_TRUTH = Path(__file__).parent / "ground_truth"


@pytest.fixture
def repo(tmp_path):
    """Build a throwaway repo: repo({"A.java": "..."}) -> ScanReport."""
    def _make(files: dict[str, str | bytes], **kw):
        for rel, content in files.items():
            p = tmp_path / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                p.write_bytes(content)
            else:
                p.write_text(content)
        return scan(tmp_path, **kw)
    _make.root = tmp_path
    return _make


def active(report):
    return [f for f in report.findings if f.usage_kind.value == "ACTIVE_USAGE"]
