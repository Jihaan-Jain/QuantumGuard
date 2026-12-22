"""The investigation workflow. Every step is written to the hash-chained audit log with its evidence."""
from __future__ import annotations

import json
import os
import secrets
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

from quantumguard_discovery.engine import scan

from . import sandbox
from .audit import AuditLog
from .planner import Plan, build_plan
from .recipes import EditError, RepoView, apply_edits
from .sandbox import TestRun, TestStatus
from .workspace import Workspace

ACTOR = "agent"


class Status(str, Enum):
    RUNNING = "RUNNING"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"    # a patch exists; a second person must decide
    NO_SAFE_PATCH = "NO_SAFE_PATCH"            # only plan items: nothing was changed
    APPROVED = "APPROVED"                      # patch released to the outbox
    REJECTED = "REJECTED"
    FAILED = "FAILED"


class ApprovalError(RuntimeError):
    pass


@dataclass
class Investigation:
    id: str
    source: str
    requested_by: str
    created: str
    status: Status = Status.RUNNING
    branch: str = ""
    baseline_tests: dict[str, Any] | None = None
    final_tests: dict[str, Any] | None = None
    commits: list[dict[str, Any]] = field(default_factory=list)      # kept recipes
    dropped: list[dict[str, Any]] = field(default_factory=list)      # recipes removed because they broke tests
    plan: dict[str, Any] = field(default_factory=dict)
    rescan: dict[str, Any] = field(default_factory=dict)
    tests_verified: bool = False
    decided_by: str | None = None
    decision_comment: str | None = None
    patch_sha256: str | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["status"] = self.status.value
        return d


class Store:
    """Investigations on disk: data/<id>/{investigation.json, audit.jsonl, evidence/, workspace/}, outbox/<id>.patch."""

    def __init__(self, root: Path):
        self.root = root
        self.outbox = root / "outbox"
        self.outbox.mkdir(parents=True, exist_ok=True)

    def dir(self, inv_id: str) -> Path:
        if not inv_id.startswith("INV-") or not inv_id[4:].replace("-", "").isalnum() or len(inv_id) > 40:
            raise ValueError("bad investigation id")
        return self.root / inv_id

    def save(self, inv: Investigation) -> None:
        p = self.dir(inv.id) / "investigation.json"
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(inv.to_dict(), indent=1))
        os.replace(tmp, p)

    def load(self, inv_id: str) -> Investigation:
        d = json.loads((self.dir(inv_id) / "investigation.json").read_text())
        d["status"] = Status(d["status"])
        return Investigation(**d)

    def list(self) -> list[Investigation]:
        return [self.load(p.name) for p in sorted(self.root.glob("INV-*")) if (p / "investigation.json").exists()]

    def audit(self, inv_id: str) -> AuditLog:
        return AuditLog(self.dir(inv_id))


def _new_id() -> str:
    return "INV-" + datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S") + "-" + secrets.token_hex(3)


def _tests_dict(run: TestRun) -> dict[str, Any]:
    d = asdict(run)
    d["status"] = run.status.value
    d.pop("output_tail")
    return d


def _vulnerable_keys(findings) -> Counter:
    return Counter((f.path, f.rule_id, f.raw_algorithm, f.quantum_status.value) for f in findings
                   if f.context.value == "MAIN" and f.usage_kind.value in ("ACTIVE_USAGE", "CONFIGURATION")
                   and f.quantum_status.value in ("QUANTUM_VULNERABLE", "CLASSICALLY_WEAK"))


def _pq_keys(findings) -> Counter:
    return Counter((f.path, f.rule_id, f.raw_algorithm, f.quantum_status.value) for f in findings
                   if f.context.value == "MAIN" and f.quantum_status.value == "PQC_STANDARD"
                   and f.usage_kind.value in ("ACTIVE_USAGE", "CONFIGURATION"))


class Agent:
    def __init__(self, store: Store, run_tests=sandbox.run_tests):
        self.store = store
        self.run_tests = run_tests          # injectable for unit tests without Docker

    # ------------------------------------------------------------------ investigate
    def investigate(self, source: Path, requested_by: str) -> Investigation:
        return self.run(self.create(source, requested_by).id)

    def create(self, source: Path, requested_by: str) -> Investigation:
        inv = Investigation(_new_id(), str(source), requested_by, datetime.now(timezone.utc).isoformat(timespec="seconds"))
        inv.branch = f"qg/migrate/{inv.id.lower()}"
        self.store.dir(inv.id).mkdir(parents=True)
        self.store.audit(inv.id).record(requested_by, "investigation.requested", {"source": str(source)})
        self.store.save(inv)
        return inv

    def run(self, inv_id: str) -> Investigation:
        inv = self.store.load(inv_id)
        log = self.store.audit(inv_id)
        try:
            self._run(inv, Path(inv.source), log)
        except Exception as e:                       # record, never leave an investigation RUNNING
            inv.status, inv.error = Status.FAILED, f"{type(e).__name__}: {e}"[:500]
            log.record(ACTOR, "investigation.failed", {"error": inv.error})
        self.store.save(inv)
        return inv

    def recover(self) -> list[str]:
        """After a restart: investigations that were RUNNING can never finish; mark them FAILED."""
        stale = []
        for inv in self.store.list():
            if inv.status == Status.RUNNING:
                inv.status, inv.error = Status.FAILED, "interrupted by an agent restart"
                self.store.audit(inv.id).record(ACTOR, "investigation.failed", {"error": inv.error})
                self.store.save(inv)
                stale.append(inv.id)
        return stale

    def _run(self, inv: Investigation, source: Path, log: AuditLog) -> None:
        d = self.store.dir(inv.id)
        ws, stats = Workspace.create(source, d / "workspace", inv.branch)
        log.record(ACTOR, "workspace.created",
                   {"files": stats.files, "bytes": stats.bytes, "tree_sha256": stats.tree_sha256,
                    "skipped": stats.skipped[:50], "baseline_commit": ws.git("rev-parse", "baseline").strip()})

        before = scan(ws.repo)
        log.record(ACTOR, "scan.baseline", {"summary": before.summary()},
                   {"scan": log.evidence(json.dumps(before.to_dict(), sort_keys=True))})

        plan = build_plan(RepoView(ws.repo), before.findings)
        inv.plan = plan.to_dict()
        log.record(ACTOR, "plan.created",
                   {"decisions": dict(Counter(i.decision for i in plan.items)), "recipes": [c.recipe for c in plan.changes],
                    "needs_review": len(plan.needs_review)},
                   {"plan": log.evidence(json.dumps(inv.plan, sort_keys=True))})

        baseline = self._test(ws, d, log, "tests.baseline")
        inv.baseline_tests = _tests_dict(baseline)

        commits = self._build(inv, ws, log, plan.changes, "recipe.applied")
        if not commits:
            inv.status = Status.NO_SAFE_PATCH
            self._finish(inv, ws, before, log)
            return

        final = self._test(ws, d, log, "tests.patched")
        if final.status != TestStatus.PASSED and baseline.status == TestStatus.PASSED:
            commits, final = self._isolate(inv, ws, d, log, commits, plan)
        inv.commits = commits
        inv.final_tests = _tests_dict(final)
        inv.tests_verified = baseline.status == TestStatus.PASSED and final.status == TestStatus.PASSED
        inv.status = Status.AWAITING_APPROVAL if commits else Status.NO_SAFE_PATCH
        self._finish(inv, ws, before, log)

    def _test(self, ws: Workspace, d: Path, log: AuditLog, action: str) -> TestRun:
        work = ws.export_copy(d / "sandbox-work")
        run = self.run_tests(work)
        log.record(ACTOR, action, {"commit": ws.head(), **_tests_dict(run)},
                   {"output": log.evidence(run.output_tail)} if run.output_tail else None)
        return run

    def _build(self, inv, ws, log, changes, action):
        """Branch = baseline + one commit per change. Recipes compute edits against the baseline, so commit k is made
        by applying the edits of changes 1..k to the baseline in a single pass (line deletions cannot shift another
        change's anchors). A change whose edits no longer apply is skipped and becomes a plan item."""
        ws.reset_to("baseline")
        applied, commits = [], []
        for change in changes:
            ws.git("checkout", "-q", "baseline", "--", ".")
            try:
                apply_edits(ws.repo, [e for c in applied + [change] for e in c.edits])
            except EditError as e:
                ws.git("checkout", "-q", "HEAD", "--", ".")
                log.record(ACTOR, "recipe.skipped", {"recipe": change.recipe, "reason": str(e)})
                self._demote(inv, change.finding_ids, f"edit could not be applied: {e}")
                continue
            sha = ws.commit_all(f"qg: {change.title}\n\nRecipe: {change.recipe}\nFindings: {', '.join(change.finding_ids)}")
            if sha is None:
                continue
            applied.append(change)
            diff = ws.git("show", "--no-color", "--no-ext-diff", "--format=", sha)
            log.record(ACTOR, action, {"recipe": change.recipe, "commit": sha, "findings": change.finding_ids},
                       {"diff": log.evidence(diff)})
            commits.append({"recipe": change.recipe, "title": change.title, "commit": sha,
                            "finding_ids": change.finding_ids, "notes": change.notes})
        return commits

    def _isolate(self, inv, ws, d, log, commits, plan):
        """Test each change alone on the baseline; keep the ones that pass and rebuild the branch from them."""
        log.record(ACTOR, "isolation.started", {"recipes": [c["recipe"] for c in commits]})
        by_recipe = {c.recipe: c for c in plan.changes}
        keep = []
        for c in commits:
            ws.reset_to("baseline")
            apply_edits(ws.repo, by_recipe[c["recipe"]].edits)
            run = self._test(ws, d, log, "tests.isolated")
            if run.status == TestStatus.PASSED:
                keep.append(by_recipe[c["recipe"]])
            else:
                drop = {**c, "tests": _tests_dict(run),
                        "reason": f"tests fail with this change alone: {', '.join(run.failed_tests[:5]) or run.status.value}"}
                inv.dropped.append(drop)
                self._demote(inv, c["finding_ids"], drop["reason"])
                log.record(ACTOR, "recipe.dropped", {"recipe": c["recipe"], "reason": drop["reason"]},
                           {"output": log.evidence(run.output_tail)} if run.output_tail else None)
        commits = self._build(inv, ws, log, keep, "recipe.reapplied")
        final = self._test(ws, d, log, "tests.final") if commits else TestRun(TestStatus.UNSUPPORTED, "none", [])
        return commits, final

    def _demote(self, inv: Investigation, finding_ids: list[str], reason: str) -> None:
        for item in inv.plan.get("items", []):
            if item["finding_id"] in finding_ids and item["decision"] == "AUTO_PATCH":
                item["decision"], item["reason"] = "PLAN_ONLY", reason

    def _finish(self, inv: Investigation, ws: Workspace, before, log: AuditLog) -> None:
        after = scan(ws.repo)
        b, a = _vulnerable_keys(before.findings), _vulnerable_keys(after.findings)
        pb, pa = _pq_keys(before.findings), _pq_keys(after.findings)
        fmt = lambda c: sorted(f"{k[0]} {k[1]} {k[2]} ({k[3]})" for k in c.elements())
        inv.rescan = {"vulnerable_before": sum(b.values()), "vulnerable_after": sum(a.values()),
                      "resolved": fmt(b - a), "introduced": fmt(a - b), "post_quantum_added": fmt(pa - pb)}
        if inv.rescan["introduced"]:
            inv.status = Status.FAILED
            inv.error = "the patch introduced new vulnerable findings"
        diff = ws.diff()
        log.record(ACTOR, "scan.patched", inv.rescan, {"scan": log.evidence(json.dumps(after.to_dict(), sort_keys=True)),
                                                      "diff": log.evidence(diff)})
        from .report import render
        report = render(inv, diff, log.head)
        (self.store.dir(inv.id) / "report.md").write_text(report)
        log.record(ACTOR, "report.written", {"status": inv.status.value}, {"report": log.evidence(report)})

    # ------------------------------------------------------------------ human decision
    def decide(self, inv_id: str, approver: str, approve: bool, comment: str = "") -> Investigation:
        inv = self.store.load(inv_id)
        log = self.store.audit(inv_id)
        if inv.status != Status.AWAITING_APPROVAL:
            raise ApprovalError(f"investigation is {inv.status.value}, not awaiting approval")
        if approver == inv.requested_by:
            log.record(approver, "decision.refused", {"reason": "requester cannot approve their own investigation"})
            raise ApprovalError("four-eyes rule: the requester cannot approve their own investigation")
        inv.decided_by, inv.decision_comment = approver, comment[:1000]
        if approve:
            ws = Workspace(self.store.dir(inv_id) / "workspace")
            patch = ws.git("format-patch", "--stdout", "--no-color", "--no-signature", "baseline..HEAD")
            digest = log.evidence(patch)
            out = self.store.outbox / f"{inv_id}.patch"
            out.write_text(patch)
            inv.status, inv.patch_sha256 = Status.APPROVED, digest
            log.record(approver, "decision.approved", {"comment": inv.decision_comment, "outbox": out.name},
                       {"patch": digest})
        else:
            inv.status = Status.REJECTED
            log.record(approver, "decision.rejected", {"comment": inv.decision_comment})
        self.store.save(inv)
        return inv
