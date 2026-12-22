"""CycloneDX 1.6 CBOM (Cryptography Bill of Materials) export."""
from __future__ import annotations

import re
import uuid
from collections import OrderedDict
from typing import Any

from .engine import ScanReport
from .models import CodeContext, Finding, Operation, Resolution, UsageKind

_FUNCTIONS = {
    Operation.KEYGEN: "keygen", Operation.ENCRYPT: "encrypt", Operation.DECRYPT: "decrypt",
    Operation.SIGN: "sign", Operation.VERIFY: "verify", Operation.DIGEST: "digest", Operation.MAC: "tag",
    Operation.KEY_DERIVATION: "keyderive",
}
_NIST_LEVEL = {
    "ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5, "ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5,
    "SHA-256": 2, "SHA3-256": 2, "SHA-384": 4, "SHA3-384": 4, "SHA-512": 5, "SHA3-512": 5,
}
_AES_LEVEL = {128: 1, 192: 3, 256: 5}


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9.\-]+", "-", s.lower()).strip("-")


def _asset_name(f: Finding) -> str:
    if f.parameter_set:
        return f.parameter_set
    parts = [f.label]
    for q in (f.mode, f.padding):
        if q and q not in parts[0] and q != "NoPadding":
            parts.append(q)
    if f.hash and f.primitive in ("signature", "mac", "kdf") and f.hash not in parts[0]:
        parts.append(f.hash)
    return "-".join(parts)


def _nist_level(f: Finding) -> int | None:
    if f.quantum_status.value == "QUANTUM_VULNERABLE":
        return 0
    if f.parameter_set in _NIST_LEVEL:
        return _NIST_LEVEL[f.parameter_set]
    if f.algorithm in _NIST_LEVEL:
        return _NIST_LEVEL[f.algorithm]
    if f.algorithm == "AES" and f.key_size in _AES_LEVEL:
        return _AES_LEVEL[f.key_size]
    return None


def _occurrence(f: Finding) -> dict[str, Any]:
    return {"location": f.path, "line": f.line, "symbol": f.symbol or "", "additionalContext": f.evidence}


def to_cbom(report: ScanReport, include_tests: bool = False) -> dict[str, Any]:
    contexts = {CodeContext.MAIN, CodeContext.EXAMPLE} | ({CodeContext.TEST} if include_tests else set())
    app_ref = f"app:{_slug(report.repository)}"
    algos: OrderedDict[str, dict[str, Any]] = OrderedDict()
    others: list[dict[str, Any]] = []
    libs: OrderedDict[str, dict[str, Any]] = OrderedDict()
    excluded_unresolved = 0

    for f in report.findings:
        if f.context not in contexts:
            continue
        if f.usage_kind == UsageKind.DEPENDENCY_DECLARED:
            ref = f"lib:{f.library}"
            if ref not in libs:
                eco = "maven" if f.rule_id.endswith("maven") else "pypi"
                coord = f.library.replace(":", "/")
                purl = f"pkg:{eco}/{coord}" + (f"@{f.version}" if f.version and "$" not in f.version else "")
                libs[ref] = {"type": "library", "bom-ref": ref, "name": f.library, "purl": purl,
                             **({"version": f.version} if f.version else {})}
            continue
        if f.usage_kind not in (UsageKind.ACTIVE_USAGE, UsageKind.CONFIGURATION, UsageKind.CERTIFICATE,
                                UsageKind.KEY_MATERIAL):
            continue
        if f.resolution == Resolution.UNRESOLVED or not f.algorithm:
            excluded_unresolved += 1
            continue
        algo = _algorithm_component(algos, f)
        if f.usage_kind == UsageKind.CERTIFICATE:
            others.append(_certificate_component(f, algo["bom-ref"]))
        elif f.usage_kind == UsageKind.KEY_MATERIAL:
            others.append(_key_component(f, algo["bom-ref"]))

    for c in algos.values():
        props = c["cryptoProperties"]["algorithmProperties"]
        props["cryptoFunctions"] = sorted(props["cryptoFunctions"]) or ["unknown"]

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": report.started_at,
            "tools": {"components": [{"type": "application", "name": "quantumguard-discovery",
                                      "version": report.scanner_version}]},
            "component": {"type": "application", "bom-ref": app_ref, "name": report.repository},
            "properties": [
                {"name": "quantumguard:contexts", "value": ",".join(sorted(c.value for c in contexts))},
                {"name": "quantumguard:unresolvedFindingsExcluded", "value": str(excluded_unresolved)},
            ],
        },
        "components": list(algos.values()) + others + list(libs.values()),
        "dependencies": [{"ref": app_ref, "dependsOn": list(libs.keys()),
                          "provides": list(algos.keys()) + [o["bom-ref"] for o in others]}],
    }


def _algorithm_component(algos: OrderedDict, f: Finding) -> dict[str, Any]:
    name = _asset_name(f)
    ref = f"crypto/algorithm/{_slug(name)}"
    c = algos.get(ref)
    if c is None:
        props: dict[str, Any] = {"primitive": f.primitive or "unknown", "executionEnvironment": "software-plain-ram",
                                 "cryptoFunctions": set()}
        if f.parameter_set or f.key_size:
            props["parameterSetIdentifier"] = str(f.parameter_set or f.key_size)
        if f.curve:
            props["curve"] = f.curve
        if f.mode:
            props["mode"] = f.mode.lower() if f.mode.lower() in ("cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr") \
                else "other"
        if f.padding:
            props["padding"] = {"OAEP": "oaep", "PKCS1v1.5": "pkcs1v15"}.get(f.padding, "other")
        lvl = _nist_level(f)
        if lvl is not None:
            props["nistQuantumSecurityLevel"] = lvl
        c = {"type": "cryptographic-asset", "bom-ref": ref, "name": name,
             "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
             "evidence": {"occurrences": []},
             "properties": [{"name": "quantumguard:quantumStatus", "value": f.quantum_status.value}]}
        algos[ref] = c
    fn = _FUNCTIONS.get(f.operation)
    if fn:
        c["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"].add(fn)
    c["evidence"]["occurrences"].append(_occurrence(f))
    return c


def _certificate_component(f: Finding, key_algo_ref: str) -> dict[str, Any]:
    a = f.attributes
    return {"type": "cryptographic-asset", "bom-ref": f"crypto/certificate/{f.id}",
            "name": a.get("subject", f.path),
            "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
                "subjectName": a.get("subject", ""), "issuerName": a.get("issuer", ""),
                "notValidAfter": a.get("not_valid_after", ""), "subjectPublicKeyRef": key_algo_ref,
                "certificateFormat": "X.509"}},
            "evidence": {"occurrences": [_occurrence(f)]}}


def _key_component(f: Finding, algo_ref: str) -> dict[str, Any]:
    props: dict[str, Any] = {"type": f.attributes.get("material_type", "unknown"), "algorithmRef": algo_ref}
    if f.key_size:
        props["size"] = f.key_size
    return {"type": "cryptographic-asset", "bom-ref": f"crypto/key/{f.id}", "name": f"{f.label} key",
            "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": props},
            "evidence": {"occurrences": [_occurrence(f)]}}
