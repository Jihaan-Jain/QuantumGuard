"""Config scanner: algorithm names in .properties / .yml / .conf files (e.g. jwt.algorithm=RS256)."""
from __future__ import annotations

import re

from ..algorithms import Primitive, QuantumStatus, classify
from ..models import CodeContext, Finding, Operation, Resolution, UsageKind
from ..repo import RepoFile

_KEY_HINT = re.compile(r"(alg|cipher|signature|signing|jws|jwt|ssl|tls|protocol|digest|hash|curve|kex|key[-_.]?exchange)",
                       re.I)
_SECRET_KEY = re.compile(r"(password|passwd|secret|token|credential|private[-_.]?key|api[-_.]?key)", re.I)
_LINE = re.compile(r"^\s*(?P<key>[A-Za-z0-9_.\-\[\]]+)\s*[:=]\s*(?P<value>.+?)\s*$")
_SPLIT = re.compile(r"[,\s\[\]\"'`;]+")
_SUITE = re.compile(r"^TLS_(?P<kx>ECDHE|ECDH|DHE|DH|RSA)_(?:(?P<auth>RSA|ECDSA|DSS)_)?WITH_(?P<enc>.+)$")
_KX = {"ECDHE": "ECDH", "ECDH": "ECDH", "DHE": "DH", "DH": "DH", "RSA": "RSA"}


class ConfigScanner:
    language = "config"

    def scan(self, f: RepoFile, text: str, context: CodeContext) -> list[Finding]:
        out: list[Finding] = []
        for i, raw_line in enumerate(text.splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith(("#", "!", "//")):
                continue
            m = _LINE.match(stripped.lstrip("- "))
            if not m:
                continue
            key, value = m.group("key"), m.group("value").split(" #")[0]
            if _SECRET_KEY.search(key) or not _KEY_HINT.search(key):
                continue   # never inspect or echo secret-bearing keys
            for tok in filter(None, _SPLIT.split(value)):
                if tok.isdigit():
                    continue
                fnd = self._token(f, context, i, key, tok, stripped)
                if fnd:
                    out.append(fnd)
        return out

    def _token(self, f: RepoFile, ctx: CodeContext, line: int, key: str, tok: str, ev: str) -> Finding | None:
        suite = _SUITE.match(tok)
        info = None
        notes = []
        if suite:
            info = classify(_KX[suite.group("kx")], Primitive.KEY_AGREE)
            notes.append(f"TLS cipher suite; key exchange {suite.group('kx')}"
                         + (f", authentication {suite.group('auth')}" if suite.group("auth") else ""))
        else:
            info = classify(tok)
        if info is None:
            return None
        op = Operation.TLS if info.family == "TLS" or suite else (
            Operation.JWT if re.search(r"jw[ts]", key, re.I) else Operation.NONE)
        fnd = Finding(rule_id="config.algorithm", path=f.rel_path, line=line, column=1, language="config",
                      usage_kind=UsageKind.CONFIGURATION, context=ctx, evidence=ev[:240], raw_algorithm=tok,
                      operation=op, resolution=Resolution.LITERAL, api=key)
        fnd.apply_algorithm(info)
        fnd.notes.extend(notes)
        if info.status == QuantumStatus.UNKNOWN:
            fnd.needs_review = True
        return fnd
