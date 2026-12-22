"""Finding and report data model."""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

from .algorithms import AlgorithmInfo, QuantumStatus


class UsageKind(str, Enum):
    ACTIVE_USAGE = "ACTIVE_USAGE"              # an API call that performs/sets up a crypto operation
    CONFIGURATION = "CONFIGURATION"            # algorithm named in a config file
    CERTIFICATE = "CERTIFICATE"                # X.509 certificate stored in the repo
    KEY_MATERIAL = "KEY_MATERIAL"              # private/public key or keystore stored in the repo
    IMPORT = "IMPORT"                          # crypto module imported (no operation by itself)
    DEPENDENCY_DECLARED = "DEPENDENCY_DECLARED"  # crypto library declared in a build file
    COMMENT = "COMMENT"                        # algorithm only mentioned in a comment


class CodeContext(str, Enum):
    MAIN = "MAIN"
    TEST = "TEST"
    EXAMPLE = "EXAMPLE"


class Resolution(str, Enum):
    LITERAL = "LITERAL"        # algorithm given as a literal at the call site
    CONSTANT = "CONSTANT"      # resolved through a constant (same file or repo-wide)
    API_IMPLIED = "API_IMPLIED"  # API itself fixes the algorithm (e.g. hashlib.md5, rsa.generate_private_key)
    UNRESOLVED = "UNRESOLVED"  # algorithm is dynamic / not statically known -> needs review
    NOT_APPLICABLE = "NOT_APPLICABLE"


class Operation(str, Enum):
    KEYGEN = "KEYGEN"
    ENCRYPT = "ENCRYPT"
    DECRYPT = "DECRYPT"
    CIPHER = "CIPHER"          # direction not determined
    SIGN = "SIGN"
    VERIFY = "VERIFY"
    SIGNATURE = "SIGNATURE"    # direction not determined
    DIGEST = "DIGEST"
    MAC = "MAC"
    KEY_AGREEMENT = "KEY_AGREEMENT"
    KEY_IMPORT = "KEY_IMPORT"
    KEY_DERIVATION = "KEY_DERIVATION"
    TLS = "TLS"
    JWT = "JWT"
    CERTIFICATE_LOAD = "CERTIFICATE_LOAD"
    NONE = "NONE"


# Confidence = confidence that the reported algorithm is what actually executes at this site.
CONFIDENCE = {
    Resolution.LITERAL: 1.0,
    Resolution.API_IMPLIED: 1.0,
    Resolution.CONSTANT: 0.95,
    Resolution.UNRESOLVED: 0.0,
    Resolution.NOT_APPLICABLE: 1.0,
}


@dataclass
class Finding:
    rule_id: str
    path: str
    line: int
    language: str
    usage_kind: UsageKind
    context: CodeContext
    evidence: str
    algorithm: str | None = None          # canonical family, e.g. RSA, ECDSA, SHA-1
    raw_algorithm: str | None = None      # as written in the source
    primitive: str | None = None
    quantum_status: QuantumStatus = QuantumStatus.UNKNOWN
    operation: Operation = Operation.NONE
    resolution: Resolution = Resolution.NOT_APPLICABLE
    api: str | None = None                # e.g. KeyPairGenerator.getInstance, hashlib.md5
    symbol: str | None = None             # enclosing Class.method / function
    column: int = 0
    key_size: int | None = None
    curve: str | None = None
    hash: str | None = None
    mode: str | None = None
    padding: str | None = None
    parameter_set: str | None = None
    library: str | None = None            # for dependency findings: group:artifact or package
    version: str | None = None
    notes: list[str] = field(default_factory=list)
    attributes: dict[str, str] = field(default_factory=dict)   # structured extras, e.g. certificate subject
    confidence: float = 1.0
    needs_review: bool = False
    id: str = ""

    def apply_algorithm(self, info: AlgorithmInfo | None) -> None:
        if info is None:
            return
        self.algorithm = info.family
        self.primitive = info.primitive.value
        self.quantum_status = info.status
        self.hash = self.hash or info.hash
        self.mode = self.mode or info.mode
        self.padding = self.padding or info.padding
        self.curve = self.curve or info.curve
        self.parameter_set = self.parameter_set or info.parameter_set
        for n in info.notes:
            if n not in self.notes:
                self.notes.append(n)

    @property
    def label(self) -> str:
        if not self.algorithm:
            return self.library or "UNKNOWN"
        if self.parameter_set:
            return self.parameter_set
        if self.algorithm in ("HMAC", "PBKDF2") and self.hash:
            return f"{self.algorithm}-{self.hash}"
        if self.key_size:
            return f"{self.algorithm}-{self.key_size}"
        if self.curve:
            return f"{self.algorithm}-{self.curve}"
        return self.algorithm

    def finalize(self) -> None:
        self.confidence = CONFIDENCE[self.resolution]
        if self.resolution == Resolution.UNRESOLVED:
            self.needs_review = True
        h = hashlib.sha256(
            f"{self.rule_id}|{self.path}|{self.line}|{self.column}|{self.raw_algorithm}|{self.library}".encode()
        ).hexdigest()
        self.id = "QG-" + h[:12]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        for k, v in list(d.items()):
            if isinstance(v, Enum):
                d[k] = v.value
        d["label"] = self.label
        return {k: v for k, v in d.items() if v not in (None, [], "", {})}


@dataclass
class SkippedFile:
    path: str
    reason: str


@dataclass
class ScanError:
    path: str
    error: str
