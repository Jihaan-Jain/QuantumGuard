"""Markdown migration report. Repository content is quoted, never interpreted: it only ever appears inside fenced
blocks whose fence is longer than any backtick run in the content, so it cannot close the fence and pose as report
text (or as instructions to whoever, or whatever, reads the report next)."""
from __future__ import annotations

import re
from collections import defaultdict

from .knowledge import GUIDANCE, Category

_MAX_DIFF = 60_000


def quote(text: str, lang: str = "") -> str:
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{lang}\n{text.rstrip()}\n{fence}"


def _cell(text: str) -> str:
    """Untrusted text inside a table cell: one line, no pipes or markup that could restructure the table."""
    text = re.sub(r"[\r\n]+", " ", text)[:160]
    return "`" + text.replace("`", "'").replace("|", "\\|") + "`"


def render(inv, diff: str, audit_head: str) -> str:
    items = inv.plan.get("items", [])
    out = [f"# Migration investigation {inv.id}", "",
           f"- Source: `{inv.source}`  ",
           f"- Requested by: {inv.requested_by}, {inv.created}  ",
           f"- Status: **{inv.status.value}**" + (f" ({inv.error})" if inv.error else ""), "",
           "## Summary", ""]
    by_decision = defaultdict(list)
    for i in items:
        by_decision[i["decision"]].append(i)
    out += ["| Decision | Findings |", "|---|---|"]
    for k in ("AUTO_PATCH", "PLAN_ONLY", "BLOCKED", "NO_ACTION"):
        out.append(f"| {k} | {len(by_decision.get(k, []))} |")
    rs = inv.rescan
    if rs:
        out += ["", f"Vulnerable findings in main code: **{rs['vulnerable_before']} → {rs['vulnerable_after']}** "
                    f"(rescan of the patched branch)."]
    bt, ft = inv.baseline_tests, inv.final_tests
    if bt:
        out.append(f"Tests before: {bt['status']} ({bt['tests']} tests, {bt['failures']} failures, {bt['errors']} errors).")
    if ft:
        out.append(f"Tests after: {ft['status']} ({ft['tests']} tests, {ft['failures']} failures, {ft['errors']} errors).")
    if inv.commits and not inv.tests_verified:
        out.append("**Tests did not confirm this patch** (the baseline was not green, or the sandbox could not run "
                   "them). Review it as untested.")
    if inv.commits:
        out += ["", "## Changes in the patch", ""]
        for c in inv.commits:
            out.append(f"- **{c['title']}** (`{c['recipe']}`, commit `{c['commit'][:12]}`)")
            out += [f"  - {n}" for n in c["notes"]]
    if inv.dropped:
        out += ["", "## Changes dropped because they broke tests", "",
                "Each was tested alone on the baseline. The failing tests show behaviour that depends on the old "
                "algorithm; the finding stays in the plan.", ""]
        for c in inv.dropped:
            out.append(f"- **{c['title']}** (`{c['recipe']}`): {c['tests']['status']}, failing:")
            out.append(quote("\n".join(c["tests"]["failed_tests"]) or "(no test names reported)"))
    out += ["", "## Findings", ""]
    for decision in ("AUTO_PATCH", "PLAN_ONLY", "BLOCKED"):
        group = by_decision.get(decision, [])
        if not group:
            continue
        out += [f"### {decision} ({len(group)})", "", "| Where | Algorithm | Category | Why |", "|---|---|---|---|"]
        for i in group:
            out.append(f"| {_cell(i['path'] + ':' + str(i['line']))} | {_cell(i['algorithm'])} | {i['category']} | "
                       f"{_cell(i['reason'])} |")
        out.append("")
    if by_decision.get("NO_ACTION"):
        out.append(f"Not changed (test-only code): {len(by_decision['NO_ACTION'])} findings.")
    if inv.plan.get("needs_review"):
        out += ["", f"Algorithm not determined statically, needs a human: {len(inv.plan['needs_review'])} findings."]
    cats = sorted({i["category"] for i in items if i["decision"] in ("PLAN_ONLY", "BLOCKED", "AUTO_PATCH")})
    if cats:
        out += ["", "## Migration guidance (with evidence)", ""]
        for c in cats:
            g = GUIDANCE.get(Category(c))
            if not g:
                continue
            out += [f"### {c}: {g.target}", "", g.summary, ""]
            out += [f"- {s}" for s in g.steps]
            if g.min_runtime:
                out.append(f"- Minimum runtime: {g.min_runtime}")
            if g.evidence:
                out += ["", "Evidence:"] + [f"- {e.claim} ({e.source})" for e in g.evidence]
            out.append("")
        sites = [i for i in items if i["decision"] in ("PLAN_ONLY", "BLOCKED")]
        if sites:
            out += ["Source lines behind the plan items (quoted from the repository):", ""]
            out.append(quote("\n".join(f"{i['path']}:{i['line']}: {i['evidence']}" for i in sites)))
    if rs and (rs["resolved"] or rs["post_quantum_added"]):
        out += ["", "## Rescan", "", "Resolved:"]
        out.append(quote("\n".join(rs["resolved"]) or "(none)"))
        out += ["", "Post-quantum algorithms now in use:"]
        out.append(quote("\n".join(rs["post_quantum_added"]) or "(none)"))
    if diff:
        out += ["", "## Patch", ""]
        out.append(quote(diff if len(diff) <= _MAX_DIFF else diff[:_MAX_DIFF] + "\n... (truncated; full patch in the "
                                                                                 "audit evidence)", "diff"))
    out += ["", "## Approval", "",
            "The patch is not applied anywhere. A second person (not the requester) approves or rejects it; on "
            "approval it is released as a `git format-patch` file to apply with `git am`.", "",
            f"Audit log head: `{audit_head}`. Verify the chain with `qg-agent verify-audit {inv.id}`.", ""]
    return "\n".join(out)
