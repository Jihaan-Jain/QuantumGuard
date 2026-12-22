"""Certificates and key material committed to the repository.

Files are parsed (never executed) with pyca/cryptography. Key bytes are never copied into findings.
"""
from __future__ import annotations

import re
import warnings

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa, x448, x25519

from ..algorithms import classify, normalize_curve
from ..models import CodeContext, Finding, Operation, Resolution, UsageKind
from ..repo import RepoFile

_PEM = re.compile(rb"-----BEGIN (?P<label>[A-Z0-9 ]+)-----.*?-----END (?P=label)-----", re.S)
REDACTED = "[REDACTED key material]"


def describe_key(key) -> tuple[str, int | None, str | None]:
    """(family, key_size, curve) for a public or private key object."""
    if isinstance(key, (rsa.RSAPublicKey, rsa.RSAPrivateKey)):
        return "RSA", key.key_size, None
    if isinstance(key, (ec.EllipticCurvePublicKey, ec.EllipticCurvePrivateKey)):
        return "EC", key.curve.key_size, normalize_curve(key.curve.name) or key.curve.name
    if isinstance(key, (dsa.DSAPublicKey, dsa.DSAPrivateKey)):
        return "DSA", key.key_size, None
    if isinstance(key, (ed25519.Ed25519PublicKey, ed25519.Ed25519PrivateKey)):
        return "Ed25519", None, None
    if isinstance(key, (ed448.Ed448PublicKey, ed448.Ed448PrivateKey)):
        return "Ed448", None, None
    if isinstance(key, (x25519.X25519PublicKey, x25519.X25519PrivateKey)):
        return "X25519", None, None
    if isinstance(key, (x448.X448PublicKey, x448.X448PrivateKey)):
        return "X448", None, None
    return type(key).__name__, None, None


class KeyMaterialScanner:
    language = "keymaterial"

    def scan(self, f: RepoFile, data: bytes, context: CodeContext) -> list[Finding]:
        with warnings.catch_warnings():   # e.g. deprecation notices for DSA / malformed serials in scanned certs
            warnings.simplefilter("ignore")
            return self._scan(f, data, context)

    def _scan(self, f: RepoFile, data: bytes, context: CodeContext) -> list[Finding]:
        if f.kind == "keystore":
            fnd = self._new(f, context, 1, UsageKind.KEY_MATERIAL, f"keystore file ({f.abs_path.suffix})")
            fnd.resolution = Resolution.UNRESOLVED
            fnd.notes.append("keystore not opened (password-protected); review its entries")
            return [fnd]
        out = []
        blocks = list(_PEM.finditer(data))
        if blocks:
            for m in blocks:
                line = data.count(b"\n", 0, m.start()) + 1
                fnd = self._pem(f, context, line, m.group("label").decode(), m.group(0))
                if fnd:
                    out.append(fnd)
            return out
        if data.startswith((b"ssh-rsa ", b"ssh-ed25519 ", b"ecdsa-sha2-", b"ssh-dss ")):
            try:
                key = serialization.load_ssh_public_key(data.split(b"\n")[0].strip())
                return [self._key(f, context, 1, key, "SSH public key")]
            except (ValueError, TypeError) as e:
                return [self._unparsed(f, context, 1, "SSH public key", e)]
        if f.abs_path.suffix.lower() in (".der", ".cer", ".crt"):
            try:
                return [self._cert(f, context, 1, x509.load_der_x509_certificate(data))]
            except ValueError:
                return []
        return out

    def _pem(self, f: RepoFile, ctx: CodeContext, line: int, label: str, block: bytes) -> Finding | None:
        try:
            if label == "CERTIFICATE":
                return self._cert(f, ctx, line, x509.load_pem_x509_certificate(block))
            if label == "ENCRYPTED PRIVATE KEY":
                fnd = self._new(f, ctx, line, UsageKind.KEY_MATERIAL, REDACTED)
                fnd.resolution = Resolution.UNRESOLVED
                fnd.notes.append("encrypted private key committed to repository")
                return fnd
            if "PRIVATE KEY" in label:
                key = (serialization.load_ssh_private_key(block, password=None) if label == "OPENSSH PRIVATE KEY"
                       else serialization.load_pem_private_key(block, password=None))
                fnd = self._key(f, ctx, line, key, "private key")
                fnd.notes.append("PRIVATE KEY COMMITTED TO REPOSITORY - rotate and remove")
                return fnd
            if "PUBLIC KEY" in label:
                return self._key(f, ctx, line, serialization.load_pem_public_key(block), "public key")
        except (ValueError, TypeError, x509.UnsupportedGeneralNameType) as e:
            return self._unparsed(f, ctx, line, label, e)
        return None

    def _cert(self, f: RepoFile, ctx: CodeContext, line: int, cert: x509.Certificate) -> Finding:
        fam, size, curve = describe_key(cert.public_key())
        sig = cert.signature_algorithm_oid._name
        h = cert.signature_hash_algorithm.name.upper() if cert.signature_hash_algorithm else None
        ev = (f"X.509 subject={cert.subject.rfc4514_string()[:80]} issuer={cert.issuer.rfc4514_string()[:80]} "
              f"notAfter={cert.not_valid_after_utc.date().isoformat()} sigAlg={sig}")
        fnd = self._new(f, ctx, line, UsageKind.CERTIFICATE, ev)
        fnd.raw_algorithm, fnd.key_size, fnd.curve = fam, size, curve
        fnd.apply_algorithm(classify(fam))
        fnd.hash = classify(h).family if h and classify(h) else h
        fnd.notes.append(f"signature algorithm {sig}")
        fnd.attributes = {
            "subject": cert.subject.rfc4514_string(), "issuer": cert.issuer.rfc4514_string(),
            "not_valid_after": cert.not_valid_after_utc.isoformat(), "signature_algorithm": str(sig),
        }
        fnd.resolution = Resolution.LITERAL
        if fnd.hash == "SHA-1":
            fnd.notes.append("certificate signed with SHA-1")
        return fnd

    def _key(self, f: RepoFile, ctx: CodeContext, line: int, key, what: str) -> Finding:
        fam, size, curve = describe_key(key)
        fnd = self._new(f, ctx, line, UsageKind.KEY_MATERIAL, f"{REDACTED} ({what})")
        fnd.raw_algorithm = fam
        fnd.attributes = {"material_type": "private-key" if "private" in what else "public-key"}
        fnd.apply_algorithm(classify(fam))
        fnd.key_size = size if fam in ("RSA", "DSA") else None
        fnd.curve = curve
        fnd.resolution = Resolution.LITERAL
        return fnd

    def _unparsed(self, f: RepoFile, ctx: CodeContext, line: int, what: str, e: Exception) -> Finding:
        fnd = self._new(f, ctx, line, UsageKind.KEY_MATERIAL, f"{REDACTED} ({what})")
        fnd.resolution = Resolution.UNRESOLVED
        fnd.notes.append(f"could not parse {what}: {type(e).__name__}")
        return fnd

    @staticmethod
    def _new(f: RepoFile, ctx: CodeContext, line: int, kind: UsageKind, ev: str) -> Finding:
        return Finding(rule_id=f"keymaterial.{kind.value.lower()}", path=f.rel_path, line=line, column=1,
                       language="keymaterial", usage_kind=kind, context=ctx, evidence=ev,
                       operation=Operation.NONE)
