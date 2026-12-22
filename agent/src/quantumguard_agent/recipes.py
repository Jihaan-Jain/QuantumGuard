"""Rule-based code changes. Each recipe either returns exact, anchored edits or refuses with a reason.

An edit names a file, a line and the exact text expected on that line; it is applied only if that text occurs exactly
once there, and a recipe's edits are applied all-or-nothing. Recipes never run repository code and never touch test
code. Anything a recipe cannot prove safe from the source becomes a refusal, which the planner turns into a human
plan item instead of a guess.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from quantumguard_discovery.models import Finding

from .knowledge import Category

PQ_SIGNATURE = "ML-DSA-65"
PQ_TLS_GROUP = "X25519MLKEM768"
SAFE_HASH = "SHA-256"
MIN_JDK_FOR_MLDSA = 24
TARGET_JDK = 25
_CLASSICAL_SIG_FAMILIES = {"RSA", "ECDSA", "EC", "ED25519", "EDDSA", "DSA"}
_IDENT = re.compile(r"getInstance\(\s*([A-Za-z_][\w.]*)\s*[,)]")


@dataclass
class Edit:
    path: str
    line: int                    # 1-based
    old: str                     # must occur exactly once on that line
    new: str
    delete_line: bool = False


@dataclass
class Change:
    recipe: str
    title: str
    category: Category
    finding_ids: list[str]
    edits: list[Edit]
    notes: list[str] = field(default_factory=list)


@dataclass
class Refusal:
    recipe: str
    category: Category
    finding_ids: list[str]
    reason: str


class RepoView:
    """Read-only view of the workspace for recipes."""

    def __init__(self, root: Path):
        self.root = root
        self._cache: dict[str, list[str]] = {}

    def lines(self, rel: str) -> list[str]:
        if rel not in self._cache:
            self._cache[rel] = (self.root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
        return self._cache[rel]

    def line(self, rel: str, n: int) -> str:
        ls = self.lines(rel)
        return ls[n - 1] if 0 < n <= len(ls) else ""

    def java_files(self, main_only: bool = True) -> list[str]:
        out = []
        for p in sorted(self.root.rglob("*.java")):
            rel = p.relative_to(self.root).as_posix()
            if main_only and ("/test/" in f"/{rel}" or rel.startswith("test/")):
                continue
            out.append(rel)
        return out

    def grep(self, pattern: re.Pattern[str], files: list[str]) -> list[tuple[str, int, str]]:
        hits = []
        for rel in files:
            for i, text in enumerate(self.lines(rel), start=1):
                if pattern.search(text):
                    hits.append((rel, i, text))
        return hits


# ---------------------------------------------------------------- shared helpers

def _literal_or_constant_edit(view: RepoView, f: Finding, new_value: str,
                              allowed_use_sites: set[tuple[str, int]]) -> tuple[Edit | None, str | None]:
    """Edit that changes the algorithm string of a getInstance call, where it is written. (edit, refusal reason)"""
    raw = f.raw_algorithm or ""
    line = view.line(f.path, f.line)
    if f.resolution.value == "LITERAL":
        token = f'"{raw}"'
        if line.count(token) != 1:
            return None, f"cannot anchor the literal {token} on {f.path}:{f.line}"
        return Edit(f.path, f.line, token, f'"{new_value}"'), None
    if f.resolution.value != "CONSTANT":
        return None, "algorithm is not a literal or a resolved constant"
    m = _IDENT.search(line)
    if not m:
        return None, f"cannot find the constant name on {f.path}:{f.line}"
    parts = m.group(1).split(".")
    name, owner = parts[-1], (parts[-2] if len(parts) > 1 else None)
    files = view.java_files()
    defs = [h for h in view.grep(re.compile(rf'\b{re.escape(name)}\s*=\s*"{re.escape(raw)}"\s*;'), files)
            if owner is None or re.search(rf"\b(class|interface|enum|record)\s+{re.escape(owner)}\b",
                                          "\n".join(view.lines(h[0])))]
    if len(defs) != 1:
        return None, f"constant {m.group(1)} = \"{raw}\" is defined {len(defs)} times; expected exactly one"
    dpath, dline, _ = defs[0]
    uses = [(p, n) for p, n, _ in view.grep(re.compile(rf"\b{re.escape(name)}\b"), files) if (p, n) != (dpath, dline)]
    others = [u for u in uses if u not in allowed_use_sites]
    if others:
        where = ", ".join(f"{p}:{n}" for p, n in others[:3])
        return None, f"constant {m.group(1)} is also used outside the migrated calls ({where}); changing it is not local"
    return Edit(dpath, dline, f'"{raw}"', f'"{new_value}"'), None


def _bump_java_release(view: RepoView) -> tuple[list[Edit], list[str]]:
    """Raise an explicit Maven release/source/target below JDK 24 to 25, so builds fail fast on an older JDK."""
    pom = view.root / "pom.xml"
    if not pom.is_file():
        return [], [f"no pom.xml: make sure the runtime is JDK {MIN_JDK_FOR_MLDSA}+"]
    edits, notes = [], []
    pat = re.compile(r"<(maven\.compiler\.release|maven\.compiler\.source|maven\.compiler\.target|release)>"
                     r"\s*(1\.)?(\d+)\s*</\1>")
    for i, text in enumerate(view.lines("pom.xml"), start=1):
        m = pat.search(text)
        if m and int(m.group(3)) < MIN_JDK_FOR_MLDSA:
            edits.append(Edit("pom.xml", i, m.group(0), f"<{m.group(1)}>{TARGET_JDK}</{m.group(1)}>"))
    if edits:
        notes.append(f"Java release raised to {TARGET_JDK}: ML-DSA needs JDK {MIN_JDK_FOR_MLDSA}+ at run time")
    else:
        notes.append(f"no explicit Java release below {MIN_JDK_FOR_MLDSA} found; make sure the runtime is JDK "
                     f"{MIN_JDK_FOR_MLDSA}+")
    return edits, notes


def _main(fs: list[Finding]) -> list[Finding]:
    return [f for f in fs if f.context.value == "MAIN" and f.usage_kind.value == "ACTIVE_USAGE"]


# ---------------------------------------------------------------- recipes

def java_signature_to_mldsa(view: RepoView, findings: list[Finding]) -> tuple[list[Change], list[Refusal]]:
    """Self-contained signers only: the same file generates the key pair and signs/verifies with it."""
    rid, changes, refusals = "java.signature.ml-dsa", [], []
    by_file: dict[str, list[Finding]] = {}
    for f in _main(findings):
        if f.language == "java" and f.quantum_status.value == "QUANTUM_VULNERABLE":
            by_file.setdefault(f.path, []).append(f)
    all_edits: list[Edit] = []
    pending: list[Change] = []
    for path, fs in sorted(by_file.items()):
        sigs = [f for f in fs if f.rule_id == "java.jca.Signature" and (f.algorithm or "").upper() in _CLASSICAL_SIG_FAMILIES]
        gens = [f for f in fs if f.rule_id == "java.jca.KeyPairGenerator" and (f.algorithm or "").upper() in _CLASSICAL_SIG_FAMILIES]
        if not sigs:
            continue
        ids = [f.id for f in sigs + gens]
        text = "\n".join(view.lines(path))
        reason = None
        if not gens:
            reason = ("keys are not generated in this file: they come from a key store, a partner or configuration, "
                      "so the key owner must migrate first")
        elif any(f.rule_id == "java.jca.Cipher" for f in fs):
            reason = "the same file also encrypts with a classical public key: key use is mixed"
        elif re.search(r"\b(KeyFactory|KeyStore|CertificateFactory|X509EncodedKeySpec|PKCS8EncodedKeySpec)\b", text):
            reason = "the file imports or loads keys (KeyFactory/KeyStore/certificates): key formats and owners change"
        elif any(f.resolution.value not in ("LITERAL", "CONSTANT") for f in sigs + gens):
            reason = "an algorithm argument is not statically known"
        if reason:
            refusals.append(Refusal(rid, Category.SIGNATURE, ids, reason))
            continue
        edits: list[Edit] = []
        use_sites = {(f.path, f.line) for f in sigs}
        for f in sigs + gens:
            e, why = _literal_or_constant_edit(view, f, PQ_SIGNATURE, use_sites)
            if why:
                reason = why
                break
            if e not in edits:
                edits.append(e)
        if reason is None:
            for g in gens:
                m = re.search(r"(\w+)\s*=\s*KeyPairGenerator\.getInstance", view.line(g.path, g.line))
                if not m:
                    reason = f"cannot tell which variable holds the generator on {g.path}:{g.line}"
                    break
                inits = [(i, t) for i, t in enumerate(view.lines(path), start=1)
                         if re.match(rf"^\s*{re.escape(m.group(1))}\.initialize\([^;]*\);\s*$", t)]
                if len(inits) > 1:
                    reason = f"{m.group(1)}.initialize(...) is called {len(inits)} times"
                    break
                for i, t in inits:            # ML-DSA's parameter set comes from its name, not a key size
                    edits.append(Edit(path, i, t, "", delete_line=True))
        if reason:
            refusals.append(Refusal(rid, Category.SIGNATURE, ids, reason))
            continue
        notes = []
        if re.search(r"\bPublicKey\s+\w+\s*\(\s*\)", text):
            notes.append("the class exports its public key: anything that stores or verifies with it elsewhere must "
                         "accept ML-DSA keys (1,952 bytes) and signatures (3,309 bytes)")
        pending.append(Change(rid, f"Sign with {PQ_SIGNATURE} in {path}", Category.SIGNATURE, ids, edits, notes))
        all_edits += edits
    if pending:
        bump, notes = _bump_java_release(view)
        pending[0].edits += bump
        pending[0].notes += notes
        # one commit for the whole recipe keeps the shared constant and the release bump together
        merged = Change(rid, f"Sign with {PQ_SIGNATURE} (FIPS 204) instead of RSA/ECDSA", Category.SIGNATURE,
                        [i for c in pending for i in c.finding_ids], _dedupe([e for c in pending for e in c.edits]),
                        [n for c in pending for n in c.notes])
        changes.append(merged)
    return changes, refusals


def java_weak_hash_to_sha256(view: RepoView, findings: list[Finding]) -> tuple[list[Change], list[Refusal]]:
    rid, edits, ids, refusals = "java.hash.sha-256", [], [], []
    targets = [f for f in _main(findings) if f.rule_id == "java.jca.MessageDigest"
               and (f.algorithm or "").upper() in ("MD5", "SHA-1", "MD2", "MD4")]
    use_sites = {(f.path, f.line) for f in targets}
    for f in targets:
        e, why = _literal_or_constant_edit(view, f, SAFE_HASH, use_sites)
        if why:
            refusals.append(Refusal(rid, Category.WEAK_HASH, [f.id], why))
            continue
        ids.append(f.id)
        if e not in edits:
            edits.append(e)
    changes = [Change(rid, f"Hash with {SAFE_HASH} instead of MD5/SHA-1", Category.WEAK_HASH, ids, edits,
                      ["digest length changes (SHA-1 20 → SHA-256 32 bytes): stored or exchanged digests must be "
                       "recomputed or dual-read"])] if edits else []
    return changes, refusals


def python_weak_hash_to_sha256(view: RepoView, findings: list[Finding]) -> tuple[list[Change], list[Refusal]]:
    rid, edits, ids, refusals = "python.hash.sha-256", [], [], []
    for f in _main(findings):
        if f.language != "python" or (f.algorithm or "").upper() not in ("MD5", "SHA-1"):
            continue
        line = view.line(f.path, f.line)
        if "usedforsecurity=False" in line.replace(" ", ""):
            continue                       # declared non-security use: not a finding to patch
        m = re.search(r"hashlib\.(md5|sha1)\(", line) or re.search(r"""hashlib\.new\(\s*(['"])(md5|sha1)\1""", line, re.I)
        if not m or line.count(m.group(0)) != 1:
            refusals.append(Refusal(rid, Category.WEAK_HASH, [f.id], f"cannot anchor the hash call on {f.path}:{f.line}"))
            continue
        new = "hashlib.sha256(" if m.group(0).endswith("(") and "new" not in m.group(0) \
            else m.group(0).replace(m.group(2), "sha256")
        edits.append(Edit(f.path, f.line, m.group(0), new))
        ids.append(f.id)
    changes = [Change(rid, "Hash with SHA-256 instead of MD5/SHA-1", Category.WEAK_HASH, ids, edits,
                      ["digest length changes: stored or exchanged digests must be recomputed or dual-read"])] if edits else []
    return changes, refusals


def java_tls_hybrid_group(view: RepoView, findings: list[Finding]) -> tuple[list[Change], list[Refusal]]:
    rid, edits, ids, refusals = "java.tls.hybrid-group", [], [], []
    sites: dict[tuple[str, int], list[Finding]] = {}
    for f in _main(findings):
        if f.rule_id == "java.tls.named-groups":
            sites.setdefault((f.path, f.line), []).append(f)
    for (path, n), fs in sorted(sites.items()):
        if any(f.quantum_status.value == "PQC_STANDARD" for f in fs):
            continue                                   # already offers a post-quantum group
        line = view.line(path, n)
        group_ids = [f.id for f in fs]
        if any(f.resolution.value != "LITERAL" for f in fs):
            refusals.append(Refusal(rid, Category.TLS_GROUPS, group_ids, "the group list is not a literal at the call"))
            continue
        for anchor in ("new String[] {", "new String[]{"):
            if line.count(anchor) == 1 and "setNamedGroups" in line:
                edits.append(Edit(path, n, anchor, f'{anchor}"{PQ_TLS_GROUP}", '))
                break
        else:
            m = re.search(r'"jdk\.tls\.namedGroups"\s*,\s*"', line)
            if m and line.count(m.group(0)) == 1:
                edits.append(Edit(path, n, m.group(0), f"{m.group(0)}{PQ_TLS_GROUP},"))
            else:
                refusals.append(Refusal(rid, Category.TLS_GROUPS, group_ids, f"cannot anchor the group list on {path}:{n}"))
                continue
        ids += group_ids
    changes = [Change(rid, f"Offer {PQ_TLS_GROUP} first in TLS key exchange", Category.TLS_GROUPS, ids, edits,
                      ["classical groups are kept so older peers still connect (and still negotiate classical "
                       "key exchange, silently)",
                       "effective only on runtimes that implement the group: verified in Temurin 25.0.5.1, absent in "
                       "25.0.4.1, where the name is silently ignored"])] if edits else []
    return changes, refusals


RECIPES = (java_signature_to_mldsa, java_weak_hash_to_sha256, python_weak_hash_to_sha256, java_tls_hybrid_group)


def _dedupe(edits: list[Edit]) -> list[Edit]:
    out: list[Edit] = []
    for e in edits:
        if e not in out:
            out.append(e)
    return out


class EditError(RuntimeError):
    pass


def apply_edits(root: Path, edits: list[Edit]) -> None:
    """All-or-nothing: every anchor is checked before any file is written."""
    by_file: dict[str, list[Edit]] = {}
    for e in edits:
        by_file.setdefault(e.path, []).append(e)
    new_contents: dict[Path, str] = {}
    for rel, es in by_file.items():
        p = (root / rel).resolve()
        if root.resolve() not in p.parents:
            raise EditError(f"edit outside the workspace: {rel}")
        raw = p.read_text(encoding="utf-8")
        newline = "\r\n" if "\r\n" in raw else "\n"
        lines = raw.split(newline)
        delete: set[int] = set()
        for e in es:
            if not 0 < e.line <= len(lines):
                raise EditError(f"{rel}:{e.line}: line does not exist")
            current = lines[e.line - 1]
            if e.delete_line:
                if current != e.old:
                    raise EditError(f"{rel}:{e.line}: line changed, refusing to delete it")
                delete.add(e.line - 1)
                continue
            if current.count(e.old) != 1:
                raise EditError(f"{rel}:{e.line}: expected exactly one {e.old!r}")
            lines[e.line - 1] = current.replace(e.old, e.new, 1)
        new_contents[p] = newline.join(l for i, l in enumerate(lines) if i not in delete)
    for p, content in new_contents.items():
        p.write_text(content, encoding="utf-8")
