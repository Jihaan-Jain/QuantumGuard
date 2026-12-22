"""Real Docker sandbox. Skipped when Docker or the images are missing (build them: docs/AGENT.md)."""
import subprocess

import pytest

from quantumguard_agent import sandbox
from quantumguard_agent.sandbox import TestStatus, hardened_command
from conftest import write

needs_java = pytest.mark.skipif(not (sandbox.docker_available() and sandbox.image_present(sandbox.JAVA_IMAGE)),
                                reason="Docker / qg-sandbox-java image not available")
needs_python = pytest.mark.skipif(not (sandbox.docker_available() and sandbox.image_present(sandbox.PYTHON_IMAGE)),
                                  reason="Docker / qg-sandbox-python image not available")

PROBE = r"""
import os, socket
out = []
try:
    socket.create_connection(("1.1.1.1", 53), timeout=3); out.append("net:open")
except OSError: out.append("net:blocked")
try:
    open("/etc/qg-probe", "w"); out.append("rootfs:writable")
except OSError: out.append("rootfs:read-only")
out.append(f"uid:{os.getuid()}")
out.append("caps:" + [l for l in open("/proc/self/status") if l.startswith("CapEff")][0].split()[1])
print(" ".join(out))
"""


@pytest.mark.sandbox
@needs_python
def test_sandbox_has_no_network_no_writable_root_no_capabilities(tmp_path):
    write(tmp_path, {"probe.py": PROBE})
    r = subprocess.run(hardened_command(sandbox.PYTHON_IMAGE, tmp_path, ["python", "/work/probe.py"], "qg-sbx-probe"),
                       capture_output=True, text=True, timeout=120)
    out = r.stdout.split()
    assert "net:blocked" in out and "rootfs:read-only" in out and "uid:0" not in out
    assert "caps:0000000000000000" in out


@pytest.mark.sandbox
@needs_python
def test_python_repo_tests_run_offline(tmp_path):
    write(tmp_path, {"requirements.txt": "", "tests/test_ok.py": "def test_ok():\n    assert 1 + 1 == 2\n",
                     "tests/test_bad.py": "def test_bad():\n    assert False\n"})
    run = sandbox.run_tests(tmp_path)
    assert run.status == TestStatus.FAILED and run.tests == 2 and run.failures == 1
    assert any("test_bad" in t for t in run.failed_tests)


@pytest.mark.sandbox
@needs_java
def test_ledger_sample_baseline_passes_in_the_java_sandbox(ledger):
    run = sandbox.run_tests(ledger)
    assert run.status == TestStatus.PASSED and run.tests == 7, run.output_tail[-2000:]


@pytest.mark.sandbox
@needs_java
def test_dependency_outside_the_sandbox_toolchain_fails_offline_not_online(ledger):
    pom = ledger / "pom.xml"
    pom.write_text(pom.read_text().replace("<dependencies>", "<dependencies><dependency><groupId>com.google.guava"
                                           "</groupId><artifactId>guava</artifactId><version>33.3.1-jre</version>"
                                           "</dependency>"))
    run = sandbox.run_tests(ledger)
    assert run.status == TestStatus.BUILD_ERROR and "offline" in run.output_tail.lower()
