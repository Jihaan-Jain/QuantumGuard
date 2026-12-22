"""Turns engine findings into a per-finding decision: AUTO_PATCH (a recipe applies), PLAN_ONLY, BLOCKED or NO_ACTION."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

from quantumguard_discovery.models import Finding

from .knowledge import GUIDANCE, Category, Decision, categorize
from .recipes import RECIPES, Change, Refusal, RepoView

_ACTIONABLE = {"QUANTUM_VULNERABLE", "CLASSICALLY_WEAK", "PQC_PRESTANDARD"}
_BLOCKERS = {
    Category.JWT: "JOSE library support: the JWT library must accept ML-DSA (RFC 9964) before tokens can switch",
    Category.KEY_MATERIAL: "issuer: the CA or key owner must issue post-quantum keys/certificates first",
}
_PLAN_REASONS = {
    Category.KEY_TRANSPORT: "wire format and key distribution change; needs a versioned envelope and a transition plan",
    Category.KEY_AGREEMENT: "both protocol ends must change together",
    Category.WEAK_CIPHER: "data encrypted with it must be re-encrypted (data migration)",
    Category.OTHER: "no recipe for this pattern; needs a human decision",
}


@dataclass
class Item:
    finding_id: str
    path: str
    line: int
    evidence: str
    algorithm: str
    status: str
    category: str
    decision: str
    reason: str
    recipe: str | None = None
    target: str | None = None


@dataclass
class Plan:
    items: list[Item] = field(default_factory=list)
    changes: list[Change] = field(default_factory=list)
    needs_review: list[Item] = field(default_factory=list)   # algorithm not determined statically

    def to_dict(self) -> dict:
        return {"items": [asdict(i) for i in self.items],
                "changes": [{"recipe": c.recipe, "title": c.title, "category": c.category.value,
                             "finding_ids": c.finding_ids, "edits": [asdict(e) for e in c.edits], "notes": c.notes}
                            for c in self.changes],
                "needs_review": [asdict(i) for i in self.needs_review]}


def build_plan(view: RepoView, findings: list[Finding]) -> Plan:
    changes: list[Change] = []
    refusals: list[Refusal] = []
    for recipe in RECIPES:
        c, r = recipe(view, findings)
        changes += c
        refusals += r
    patched = {fid: c for c in changes for fid in c.finding_ids}
    refused = {fid: r for r in refusals for fid in r.finding_ids}
    cipher_files = {f.path for f in findings if f.rule_id == "java.jca.Cipher" and (f.algorithm or "") == "RSA"}
    plan = Plan(changes=changes)
    for f in findings:
        if f.usage_kind.value not in ("ACTIVE_USAGE", "CONFIGURATION"):
            continue
        cat = categorize(f)
        if f.rule_id == "java.jca.KeyPairGenerator" and f.path in cipher_files:
            cat = Category.KEY_TRANSPORT
        item = Item(f.id, f.path, f.line, f.evidence, f.label, f.quantum_status.value, cat.value,
                    Decision.NO_ACTION.value, "", target=GUIDANCE[cat].target if cat in GUIDANCE else None)
        if f.quantum_status.value == "UNKNOWN":
            item.reason = "algorithm not determined statically: " + "; ".join(f.notes[:1])
            plan.needs_review.append(item)
            continue
        if f.quantum_status.value not in _ACTIONABLE:
            continue
        if f.context.value != "MAIN":
            item.reason = f"{f.context.value.lower()} code only"
        elif f.id in patched:
            item.decision, item.recipe = Decision.AUTO_PATCH.value, patched[f.id].recipe
            item.reason = patched[f.id].title
        elif cat in _BLOCKERS:
            item.decision, item.reason = Decision.BLOCKED.value, _BLOCKERS[cat]
        elif f.id in refused:
            item.decision, item.recipe = Decision.PLAN_ONLY.value, refused[f.id].recipe
            item.reason = "recipe refused: " + refused[f.id].reason
        else:
            item.decision = Decision.PLAN_ONLY.value
            item.reason = _PLAN_REASONS.get(cat, "no recipe for this pattern; needs a human decision")
        plan.items.append(item)
    return plan
