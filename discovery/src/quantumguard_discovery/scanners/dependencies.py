"""Build-file scanner: crypto libraries declared in pom.xml, Gradle, requirements*.txt, pyproject.toml.

A declared dependency is NOT evidence of use. The engine later correlates each declaration
with import evidence and says so explicitly when none exists.
"""
from __future__ import annotations

import re
import tomllib
import xml.etree.ElementTree as ET
from dataclasses import dataclass

from ..algorithms import QuantumStatus
from ..models import CodeContext, Finding, Resolution, UsageKind
from ..repo import RepoFile


@dataclass(frozen=True)
class CryptoLib:
    name: str
    import_prefixes: tuple[str, ...]
    ecosystem: str


# Java: matched on groupId (prefix) or group:artifact
JAVA_LIBS: dict[str, CryptoLib] = {
    "org.bouncycastle": CryptoLib("Bouncy Castle", ("org.bouncycastle",), "maven"),
    "io.jsonwebtoken": CryptoLib("JJWT", ("io.jsonwebtoken",), "maven"),
    "com.nimbusds:nimbus-jose-jwt": CryptoLib("Nimbus JOSE+JWT", ("com.nimbusds",), "maven"),
    "com.auth0:java-jwt": CryptoLib("Auth0 java-jwt", ("com.auth0.jwt",), "maven"),
    "com.google.crypto.tink": CryptoLib("Google Tink", ("com.google.crypto.tink",), "maven"),
    "org.springframework.security:spring-security-crypto":
        CryptoLib("Spring Security Crypto", ("org.springframework.security.crypto",), "maven"),
    "org.conscrypt": CryptoLib("Conscrypt", ("org.conscrypt",), "maven"),
}
PY_LIBS: dict[str, CryptoLib] = {
    "cryptography": CryptoLib("pyca/cryptography", ("cryptography",), "pypi"),
    "pycryptodome": CryptoLib("PyCryptodome", ("Crypto",), "pypi"),
    "pycryptodomex": CryptoLib("PyCryptodomex", ("Cryptodome",), "pypi"),
    "pyjwt": CryptoLib("PyJWT", ("jwt",), "pypi"),
    "python-jose": CryptoLib("python-jose", ("jose",), "pypi"),
    "paramiko": CryptoLib("Paramiko", ("paramiko",), "pypi"),
    "pyopenssl": CryptoLib("pyOpenSSL", ("OpenSSL",), "pypi"),
    "rsa": CryptoLib("python-rsa", ("rsa",), "pypi"),
    "ecdsa": CryptoLib("python-ecdsa", ("ecdsa",), "pypi"),
    "pynacl": CryptoLib("PyNaCl", ("nacl",), "pypi"),
    "liboqs-python": CryptoLib("liboqs-python (PQC)", ("oqs",), "pypi"),
}

_GRADLE = re.compile(r"""["']([\w.\-]+):([\w.\-]+)(?::([\w.\-${}]+))?["']""")
_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)\s*(?:\[[^\]]*\])?\s*(?:(==|>=|<=|~=|!=|>|<)\s*([\w.*+\-]+))?")


def match_java(group: str, artifact: str) -> CryptoLib | None:
    if f"{group}:{artifact}" in JAVA_LIBS:
        return JAVA_LIBS[f"{group}:{artifact}"]
    for k, lib in JAVA_LIBS.items():
        if ":" not in k and (group == k or group.startswith(k + ".")):
            return lib
    return None


def match_py(name: str) -> CryptoLib | None:
    return PY_LIBS.get(name.lower().replace("_", "-"))


class DependencyScanner:
    language = "build"

    def scan(self, f: RepoFile, text: str, context: CodeContext) -> list[Finding]:
        name = f.abs_path.name
        if name == "pom.xml":
            return self._pom(f, text, context)
        if name.startswith("build.gradle"):
            return self._gradle(f, text, context)
        if name == "pyproject.toml":
            return self._pyproject(f, text, context)
        if name.startswith("requirements"):
            return self._requirements(f, text, context)
        return []

    def _finding(self, f, ctx, line, lib: CryptoLib, coord: str, version: str | None, ev: str) -> Finding:
        fnd = Finding(rule_id=f"deps.{lib.ecosystem}", path=f.rel_path, line=line, column=1,
                      language="build", usage_kind=UsageKind.DEPENDENCY_DECLARED, context=ctx,
                      evidence=ev.strip()[:240], library=coord, version=version, api=lib.name,
                      resolution=Resolution.NOT_APPLICABLE, quantum_status=QuantumStatus.NOT_APPLICABLE)
        if version and "$" in version:
            fnd.notes.append("version is an unresolved property")
        return fnd

    def _pom(self, f, text, ctx) -> list[Finding]:
        # ElementTree/expat does not fetch external entities; DTDs in untrusted poms are not processed.
        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            return []
        for el in root.iter():
            if "}" in el.tag:
                el.tag = el.tag.split("}", 1)[1]
        props = {p.tag: (p.text or "").strip() for p in root.findall("./properties/*")}
        lines = text.splitlines()
        out = []
        for dep in root.iter("dependency"):
            g, a = dep.findtext("groupId", "").strip(), dep.findtext("artifactId", "").strip()
            v = dep.findtext("version")
            v = v.strip() if v else None
            if v and v.startswith("${") and v[2:-1] in props:
                v = props[v[2:-1]]
            lib = match_java(g, a)
            if lib is None:
                continue
            line = next((i for i, l in enumerate(lines, 1) if f"<artifactId>{a}</artifactId>" in l), 1)
            out.append(self._finding(f, ctx, line, lib, f"{g}:{a}", v, lines[line - 1] if lines else a))
        return out

    def _gradle(self, f, text, ctx) -> list[Finding]:
        out = []
        for i, l in enumerate(text.splitlines(), 1):
            if l.strip().startswith("//"):
                continue
            for m in _GRADLE.finditer(l):
                lib = match_java(m.group(1), m.group(2))
                if lib:
                    out.append(self._finding(f, ctx, i, lib, f"{m.group(1)}:{m.group(2)}", m.group(3), l))
        return out

    def _requirements(self, f, text, ctx) -> list[Finding]:
        out = []
        for i, l in enumerate(text.splitlines(), 1):
            body = l.split("#")[0]
            if not body.strip() or body.strip().startswith("-"):
                continue
            m = _REQ.match(body)
            if m and (lib := match_py(m.group(1))):
                out.append(self._finding(f, ctx, i, lib, m.group(1).lower(), m.group(3), l))
        return out

    def _pyproject(self, f, text, ctx) -> list[Finding]:
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return []
        specs: list[str] = list(data.get("project", {}).get("dependencies", []))
        for group in data.get("project", {}).get("optional-dependencies", {}).values():
            specs.extend(group)
        poetry = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
        specs.extend(f"{k}=={v}" if isinstance(v, str) else k for k, v in poetry.items())
        lines = text.splitlines()
        out = []
        for spec in specs:
            m = _REQ.match(spec)
            if not m or not (lib := match_py(m.group(1))):
                continue
            line = next((i for i, l in enumerate(lines, 1) if re.search(rf"\b{re.escape(m.group(1))}\b", l)), 1)
            out.append(self._finding(f, ctx, line, lib, m.group(1).lower(), m.group(3), lines[line - 1]))
        return out
