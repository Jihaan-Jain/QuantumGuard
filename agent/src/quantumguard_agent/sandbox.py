"""Run a repository's tests in a throw-away container. This is the only place repository code executes.

Hardening on every run: no network, read-only root file system, all capabilities dropped, no-new-privileges,
non-root user, PID/memory/CPU limits, a wall-clock timeout, and output capped. Images are built from trusted inputs
(agent/sandbox/*) with the toolchain and test dependencies baked in, so no repository build file ever runs with
network access. A repository that needs anything else fails offline, and the report says so: the agent does not
open the network to make a build pass.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

JAVA_IMAGE = os.environ.get("QG_SANDBOX_JAVA_IMAGE", "qg-sandbox-java:1")
PYTHON_IMAGE = os.environ.get("QG_SANDBOX_PYTHON_IMAGE", "qg-sandbox-python:1")
OUTPUT_LIMIT = 64 * 1024
_RUNTIME = os.environ.get("QG_SANDBOX_RUNTIME")      # e.g. "runsc" (gVisor) where installed


class TestStatus(str, Enum):
    __test__ = False             # not a pytest test class
    PASSED = "PASSED"
    FAILED = "FAILED"            # tests ran, some failed
    BUILD_ERROR = "BUILD_ERROR"  # did not compile / could not collect / dependency missing offline
    TIMEOUT = "TIMEOUT"
    UNSUPPORTED = "UNSUPPORTED"  # no build the sandbox knows how to run
    UNAVAILABLE = "UNAVAILABLE"  # Docker or the sandbox image is missing


@dataclass
class TestRun:
    __test__ = False
    status: TestStatus
    build: str
    command: list[str]
    exit_code: int | None = None
    seconds: float = 0.0
    tests: int = 0
    failures: int = 0
    errors: int = 0
    skipped: int = 0
    failed_tests: list[str] = field(default_factory=list)
    output_tail: str = ""

    def summary(self) -> str:
        if self.status in (TestStatus.PASSED, TestStatus.FAILED):
            return (f"{self.status.value}: {self.tests} tests, {self.failures} failures, {self.errors} errors, "
                    f"{self.skipped} skipped ({self.seconds:.1f}s)")
        return f"{self.status.value} ({self.seconds:.1f}s)"


def detect_build(repo: Path) -> str | None:
    if (repo / "pom.xml").is_file():
        return "maven"
    if any((repo / f).is_file() for f in ("pyproject.toml", "setup.py", "requirements.txt")) and \
            any(repo.glob("**/test_*.py")):
        return "pytest"
    return None


def docker_available() -> bool:
    if shutil.which("docker") is None:
        return False
    r = subprocess.run(["docker", "version", "--format", "{{.Server.Version}}"], capture_output=True, timeout=20)
    return r.returncode == 0


def image_present(image: str) -> bool:
    return subprocess.run(["docker", "image", "inspect", image], capture_output=True, timeout=20).returncode == 0


def hardened_command(image: str, work: Path, argv: list[str], name: str, memory: str = "2g", cpus: str = "2",
                     pids: int = 512) -> list[str]:
    cmd = ["docker", "run", "--rm", "--name", name, "--label", "dev.quantumguard.sandbox=1",
           "--network", "none", "--read-only", "--tmpfs", "/tmp:rw,exec,size=1g",
           "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
           "--pids-limit", str(pids), "--memory", memory, "--memory-swap", memory, "--cpus", cpus,
           "--user", f"{os.getuid()}:{os.getgid()}", "--env", "HOME=/tmp",
           "--volume", f"{work.resolve()}:/work:rw", "--workdir", "/work"]
    if _RUNTIME:
        cmd += ["--runtime", _RUNTIME]
    return cmd + [image, *argv]


def run_tests(work: Path, timeout_s: int = 900) -> TestRun:
    """Run the tests of the scratch copy at `work` (which the run may modify freely)."""
    build = detect_build(work)
    if build is None:
        return TestRun(TestStatus.UNSUPPORTED, "none", [])
    image, argv = ((JAVA_IMAGE, ["mvn", "-q", "test"]) if build == "maven"
                   else (PYTHON_IMAGE, ["python", "-m", "pytest", "-q", "-p", "no:cacheprovider",
                                        "--junitxml=/tmp/junit.xml", "-o", "junit_family=xunit2"]))
    if build == "pytest":
        # junit xml must land in the bind mount to be read afterwards; /tmp is the container's tmpfs
        argv = [a.replace("/tmp/junit.xml", "/work/.qg-junit.xml") for a in argv]
    if not docker_available() or not image_present(image):
        return TestRun(TestStatus.UNAVAILABLE, build, argv)
    name = f"qg-sbx-{uuid.uuid4().hex[:12]}"
    cmd = hardened_command(image, work, argv, name)
    t0 = time.monotonic()
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout_s)
        out = (r.stdout + r.stderr)[-OUTPUT_LIMIT:].decode("utf-8", errors="replace")
        code: int | None = r.returncode
        timed_out = False
    except subprocess.TimeoutExpired as e:
        subprocess.run(["docker", "kill", name], capture_output=True, timeout=30)
        out = ((e.stdout or b"") + (e.stderr or b""))[-OUTPUT_LIMIT:].decode("utf-8", errors="replace")
        code, timed_out = None, True
    run = TestRun(TestStatus.TIMEOUT if timed_out else TestStatus.BUILD_ERROR, build, argv, code,
                  time.monotonic() - t0, output_tail=out)
    if timed_out:
        return run
    reports = list((work / "target" / "surefire-reports").glob("TEST-*.xml")) if build == "maven" \
        else [p for p in [work / ".qg-junit.xml"] if p.is_file()]
    _read_junit(reports, run)
    if run.tests == 0 and code != 0:
        run.status = TestStatus.BUILD_ERROR
    elif run.failures or run.errors or code != 0:
        run.status = TestStatus.FAILED if run.tests else TestStatus.BUILD_ERROR
    else:
        run.status = TestStatus.PASSED
    return run


def _read_junit(files: list[Path], run: TestRun) -> None:
    for f in files:
        try:
            root = ET.parse(f).getroot()        # written by the sandboxed run: parse defensively, ignore if broken
        except ET.ParseError:
            continue
        suites = [root] if root.tag == "testsuite" else root.findall("testsuite")
        for s in suites:
            run.tests += int(s.get("tests", 0))
            run.failures += int(s.get("failures", 0))
            run.errors += int(s.get("errors", 0))
            run.skipped += int(s.get("skipped", 0))
            for case in s.findall("testcase"):
                if case.find("failure") is not None or case.find("error") is not None:
                    name = f"{case.get('classname', '')}.{case.get('name', '')}"
                    run.failed_tests.append(re.sub(r"[^\w.\-\[\]()#, ]", "?", name)[:200])
