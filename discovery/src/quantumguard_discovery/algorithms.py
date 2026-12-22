"""Algorithm catalog: maps raw algorithm strings found in code to a canonical classification.

Quantum status is decided here, deterministically. ML never decides whether an
algorithm is safe (see docs/DECISIONS.md, D-003).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum


class QuantumStatus(str, Enum):
    QUANTUM_VULNERABLE = "QUANTUM_VULNERABLE"  # public-key crypto broken by Shor's algorithm
    CLASSICALLY_WEAK = "CLASSICALLY_WEAK"      # already broken/deprecated today (MD5, SHA-1, DES, RC4, TLS<1.2 ...)
    QUANTUM_RESISTANT = "QUANTUM_RESISTANT"    # symmetric / hash at adequate strength (Grover only)
    PQC_STANDARD = "PQC_STANDARD"              # FIPS 203/204/205 algorithms
    PQC_PRESTANDARD = "PQC_PRESTANDARD"        # Kyber/Dilithium/SPHINCS+ round-3 names, not the final standards
    CONTEXT_DEPENDENT = "CONTEXT_DEPENDENT"    # e.g. TLS 1.3: depends on negotiated groups / certificates
    UNKNOWN = "UNKNOWN"                        # algorithm could not be determined statically
    NOT_APPLICABLE = "NOT_APPLICABLE"          # e.g. a declared library, not an algorithm


class Primitive(str, Enum):
    """CycloneDX 1.6 algorithmProperties.primitive values."""
    PKE = "pke"
    SIGNATURE = "signature"
    KEM = "kem"
    KEY_AGREE = "key-agree"
    HASH = "hash"
    MAC = "mac"
    AE = "ae"
    BLOCK_CIPHER = "block-cipher"
    STREAM_CIPHER = "stream-cipher"
    KDF = "kdf"
    OTHER = "other"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class AlgorithmInfo:
    family: str                      # canonical family, e.g. RSA, EC, ECDSA, AES, SHA-256, TLS
    primitive: Primitive
    status: QuantumStatus
    raw: str = ""
    hash: str | None = None          # e.g. SHA-256 in SHA256withRSA / RS256
    mode: str | None = None          # e.g. GCM, ECB
    padding: str | None = None       # e.g. OAEP, PKCS1v1.5, PSS
    curve: str | None = None         # e.g. secp256r1
    parameter_set: str | None = None  # e.g. ML-DSA-65, TLSv1.2
    notes: tuple[str, ...] = field(default_factory=tuple)


V, W, R = QuantumStatus.QUANTUM_VULNERABLE, QuantumStatus.CLASSICALLY_WEAK, QuantumStatus.QUANTUM_RESISTANT
P = Primitive

# Canonical key (uppercase, no '-', '_' or spaces) -> (family, primitive, status)
_BASE: dict[str, tuple[str, Primitive, QuantumStatus]] = {
    # Shor-vulnerable public-key
    "RSA": ("RSA", P.PKE, V),
    "RSASSAPSS": ("RSA", P.SIGNATURE, V),
    "EC": ("EC", P.OTHER, V),
    "ECDSA": ("ECDSA", P.SIGNATURE, V),
    "ECDH": ("ECDH", P.KEY_AGREE, V),
    "ECDHE": ("ECDH", P.KEY_AGREE, V),
    "ECIES": ("ECIES", P.PKE, V),
    "DSA": ("DSA", P.SIGNATURE, V),
    "DH": ("DH", P.KEY_AGREE, V),
    "DIFFIEHELLMAN": ("DH", P.KEY_AGREE, V),
    "EDDSA": ("EdDSA", P.SIGNATURE, V),
    "ED25519": ("Ed25519", P.SIGNATURE, V),
    "ED448": ("Ed448", P.SIGNATURE, V),
    "XDH": ("XDH", P.KEY_AGREE, V),
    "X25519": ("X25519", P.KEY_AGREE, V),
    "DHKEM": ("DHKEM", P.KEM, V),                 # RFC 9180 DH-based KEM (JDK "DHKEM"): classical, Shor-breakable
    "X448": ("X448", P.KEY_AGREE, V),
    # Hashes
    "MD2": ("MD2", P.HASH, W),
    "MD4": ("MD4", P.HASH, W),
    "MD5": ("MD5", P.HASH, W),
    "SHA": ("SHA-1", P.HASH, W),
    "SHA1": ("SHA-1", P.HASH, W),
    "SHA224": ("SHA-224", P.HASH, R),
    "SHA256": ("SHA-256", P.HASH, R),
    "SHA384": ("SHA-384", P.HASH, R),
    "SHA512": ("SHA-512", P.HASH, R),
    "SHA512/256": ("SHA-512/256", P.HASH, R),
    "SHA3224": ("SHA3-224", P.HASH, R),
    "SHA3256": ("SHA3-256", P.HASH, R),
    "SHA3384": ("SHA3-384", P.HASH, R),
    "SHA3512": ("SHA3-512", P.HASH, R),
    "BLAKE2B": ("BLAKE2b", P.HASH, R),
    "BLAKE2S": ("BLAKE2s", P.HASH, R),
    "RIPEMD160": ("RIPEMD-160", P.HASH, R),
    "WHIRLPOOL": ("Whirlpool", P.HASH, R),
    # Symmetric
    "AES": ("AES", P.BLOCK_CIPHER, R),
    "AESGCM": ("AES", P.AE, R),
    **dict.fromkeys(["AESWRAP", "AESWRAP128", "AESWRAP192", "AESWRAP256", "AESWRAPPAD", "AESKW"],
                    ("AES", P.BLOCK_CIPHER, R)),  # AES key wrap (RFC 3394/5649)
    "CAMELLIA": ("Camellia", P.BLOCK_CIPHER, R),
    "ARIA": ("ARIA", P.BLOCK_CIPHER, R),
    "SEED": ("SEED", P.BLOCK_CIPHER, R),
    "CHACHA20": ("ChaCha20", P.STREAM_CIPHER, R),
    "CHACHA20POLY1305": ("ChaCha20-Poly1305", P.AE, R),
    "DES": ("DES", P.BLOCK_CIPHER, W),
    "DESEDE": ("3DES", P.BLOCK_CIPHER, W),
    "TRIPLEDES": ("3DES", P.BLOCK_CIPHER, W),
    "3DES": ("3DES", P.BLOCK_CIPHER, W),
    "RC2": ("RC2", P.BLOCK_CIPHER, W),
    "RC4": ("RC4", P.STREAM_CIPHER, W),
    "ARC4": ("RC4", P.STREAM_CIPHER, W),
    "ARCFOUR": ("RC4", P.STREAM_CIPHER, W),
    "BLOWFISH": ("Blowfish", P.BLOCK_CIPHER, W),
    # PQC (FIPS 203/204/205)
    "MLKEM": ("ML-KEM", P.KEM, QuantumStatus.PQC_STANDARD),
    "MLKEM512": ("ML-KEM", P.KEM, QuantumStatus.PQC_STANDARD),
    "MLKEM768": ("ML-KEM", P.KEM, QuantumStatus.PQC_STANDARD),
    "MLKEM1024": ("ML-KEM", P.KEM, QuantumStatus.PQC_STANDARD),
    "MLDSA": ("ML-DSA", P.SIGNATURE, QuantumStatus.PQC_STANDARD),
    "MLDSA44": ("ML-DSA", P.SIGNATURE, QuantumStatus.PQC_STANDARD),
    "MLDSA65": ("ML-DSA", P.SIGNATURE, QuantumStatus.PQC_STANDARD),
    "MLDSA87": ("ML-DSA", P.SIGNATURE, QuantumStatus.PQC_STANDARD),
    "SLHDSA": ("SLH-DSA", P.SIGNATURE, QuantumStatus.PQC_STANDARD),
    "KYBER": ("Kyber", P.KEM, QuantumStatus.PQC_PRESTANDARD),
    "DILITHIUM": ("Dilithium", P.SIGNATURE, QuantumStatus.PQC_PRESTANDARD),
    "SPHINCSPLUS": ("SPHINCS+", P.SIGNATURE, QuantumStatus.PQC_PRESTANDARD),
}

# accepts ML-DSA-65, ML_DSA_65 (JDK NamedParameterSpec / enum style) and MLDSA65
_PQC_PARAM = re.compile(r"^(ML[-_]?KEM|ML[-_]?DSA|SLH[-_]?DSA)[-_]?(.*)$", re.I)

_CURVES = {
    "SECP256R1": "secp256r1", "P256": "secp256r1", "PRIME256V1": "secp256r1", "NISTP256": "secp256r1",
    "SECP384R1": "secp384r1", "P384": "secp384r1", "NISTP384": "secp384r1",
    "SECP521R1": "secp521r1", "P521": "secp521r1", "NISTP521": "secp521r1",
    "SECP256K1": "secp256k1",
    "SECP224R1": "secp224r1", "P224": "secp224r1",
    "BRAINPOOLP256R1": "brainpoolP256r1",
}

_JWT = re.compile(r"^(RS|PS|ES|HS)(256|384|512)$")
_SIG_WITH = re.compile(r"^(?P<hash>[A-Z0-9\-/]+?)WITH(?P<alg>[A-Z0-9]+?)(?:AND(?P<mgf>MGF1))?(?:/(?P<pad>.+))?$", re.I)
_HMAC = re.compile(r"^HMAC[-_]?(?P<hash>.+)$", re.I)
_PBKDF2 = re.compile(r"^PBKDF2WITHHMAC(?P<hash>.+)$", re.I)
_TLS = re.compile(r"^(TLS|SSL|DTLS)(V?(?P<ver>[0-9.]+))?$", re.I)


def _key(s: str) -> str:
    return re.sub(r"[\s_\-]", "", s).upper()


def normalize_curve(raw: str) -> str | None:
    return _CURVES.get(_key(raw))


# TLS named groups (IANA): X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519Kyber768Draft00.
# Matched on the canonical key (uppercase, separators removed).
_TLS_HYBRID = re.compile(r"^(X25519|SECP256R1|SECP384R1)(MLKEM|KYBER)(768|1024)(?:DRAFT00)?$")
_FFDHE = re.compile(r"^FFDHE(2048|3072|4096|6144|8192)$")


def classify(raw: str, primitive_hint: Primitive | None = None) -> AlgorithmInfo | None:
    """Classify a raw algorithm string (JCA transformation, JWT alg, curve, hash name...).

    Returns None when the string is not a recognised algorithm.
    """
    if raw is None:
        return None
    s = raw.strip()
    if not s:
        return None

    # JCA cipher transformation: ALG/MODE/PADDING
    if "/" in s and not _key(s).startswith("SHA512/"):
        parts = s.split("/")
        base = classify(parts[0], primitive_hint)
        if base is None:
            return None
        mode = parts[1] if len(parts) > 1 and parts[1] else None
        padding = parts[2] if len(parts) > 2 and parts[2] else None
        prim = base.primitive
        notes = list(base.notes)
        status = base.status
        if base.family == "AES" and mode and mode.upper() == "GCM":
            prim = P.AE
        if mode and mode.upper() == "ECB" and base.primitive == P.BLOCK_CIPHER:
            notes.append("ECB mode leaks plaintext patterns")
            status = W
        if base.family == "RSA":
            prim = P.PKE
            mode = None  # "RSA/ECB/..." is a JCA naming artefact; RSA has no block mode
            if padding and "OAEP" in padding.upper():
                padding = "OAEP"
            elif padding and "PKCS1" in padding.upper():
                padding = "PKCS1v1.5"
        return AlgorithmInfo(base.family, prim, status, raw=raw, mode=mode, padding=padding,
                             hash=base.hash, notes=tuple(notes))

    k = _key(s)

    if s.lower() == "none":
        return AlgorithmInfo("none", P.SIGNATURE, W, raw=raw, notes=("unsigned JWT",))

    m = _JWT.match(s.upper())
    if m:
        kind, bits = m.groups()
        h = f"SHA-{bits}"
        if kind == "RS":
            return AlgorithmInfo("RSA", P.SIGNATURE, V, raw=raw, hash=h, padding="PKCS1v1.5", parameter_set=s.upper())
        if kind == "PS":
            return AlgorithmInfo("RSA", P.SIGNATURE, V, raw=raw, hash=h, padding="PSS", parameter_set=s.upper())
        if kind == "ES":
            curve = {"256": "secp256r1", "384": "secp384r1", "512": "secp521r1"}[bits]
            return AlgorithmInfo("ECDSA", P.SIGNATURE, V, raw=raw, hash=h, curve=curve, parameter_set=s.upper())
        return AlgorithmInfo("HMAC", P.MAC, R, raw=raw, hash=h, parameter_set=s.upper())

    m = _TLS_HYBRID.match(k)
    if m:
        classical, kem, bits = m.groups()
        if kem == "KYBER":
            return AlgorithmInfo("Kyber", P.KEM, QuantumStatus.PQC_PRESTANDARD, raw=raw, parameter_set=s,
                                 notes=("pre-standard hybrid TLS group (Kyber draft), replaced by ML-KEM groups",))
        return AlgorithmInfo("ML-KEM", P.KEM, QuantumStatus.PQC_STANDARD, raw=raw, parameter_set=f"ML-KEM-{bits}",
                             curve=classical.lower(),
                             notes=(f"hybrid TLS key exchange {s}: {classical.lower()} + ML-KEM-{bits}, secure if either holds",))
    m = _FFDHE.match(k)
    if m:
        return AlgorithmInfo("DH", P.KEY_AGREE, V, raw=raw, parameter_set=f"ffdhe{m.group(1)}",
                             notes=("RFC 7919 finite-field DH group",))

    m = _PQC_PARAM.match(s)
    if m and m.group(2):
        fam = re.sub(r"^(ML|SLH)[-_]?", r"\1-", m.group(1).upper())
        return AlgorithmInfo(fam, P.KEM if fam == "ML-KEM" else P.SIGNATURE, QuantumStatus.PQC_STANDARD,
                             raw=raw, parameter_set=f"{fam}-{m.group(2).upper().replace('_', '-')}")

    if k in _BASE:
        fam, prim, status = _BASE[k]
        if primitive_hint is not None and prim in (P.PKE, P.OTHER) and fam in ("RSA", "EC"):
            prim = primitive_hint
        return AlgorithmInfo(fam, prim, status, raw=raw)

    curve = normalize_curve(s)
    if curve:
        return AlgorithmInfo("EC", primitive_hint or P.OTHER, V, raw=raw, curve=curve)

    m = _HMAC.match(s)
    if m:
        inner = classify(m.group("hash"))
        if inner and inner.primitive == P.HASH:
            return AlgorithmInfo("HMAC", P.MAC, inner.status, raw=raw, hash=inner.family)

    m = _PBKDF2.match(s)
    if m:
        inner = classify(m.group("hash"))
        if inner and inner.primitive == P.HASH:
            return AlgorithmInfo("PBKDF2", P.KDF, inner.status, raw=raw, hash=inner.family)

    m = _SIG_WITH.match(re.sub(r"inP1363Format$", "", s, flags=re.I))
    if m:
        h = classify(m.group("hash"))
        alg = classify(m.group("alg"))
        if alg is not None and alg.status == V:
            pad = m.group("pad")
            padding = "PSS" if (m.group("mgf") or (pad and "PSS" in pad.upper())) else (
                "PKCS1v1.5" if alg.family == "RSA" else None)
            fam = "ECDSA" if alg.family == "EC" else alg.family
            notes = ()
            status = alg.status
            return AlgorithmInfo(fam, P.SIGNATURE, status, raw=raw, hash=h.family if h else m.group("hash"),
                                 padding=padding, notes=notes)

    m = _TLS.match(s.replace(" ", ""))
    if m:
        proto = m.group(1).upper()
        ver = m.group("ver")
        label = f"{proto}v{ver}" if ver else proto
        if proto == "SSL" or (proto == "TLS" and ver in ("1", "1.0", "1.1")):
            return AlgorithmInfo("TLS", P.OTHER, W, raw=raw, parameter_set=label,
                                 notes=("deprecated protocol version",))
        return AlgorithmInfo("TLS", P.OTHER, QuantumStatus.CONTEXT_DEPENDENT, raw=raw, parameter_set=label,
                             notes=("quantum exposure depends on negotiated key exchange and certificate",))

    return None


# Recognises algorithm mentions in free text (comments). Deliberately narrow to avoid noise.
COMMENT_ALGORITHM_RE = re.compile(
    r"\b(RSA|ECDSA|ECDH|EdDSA|Ed25519|X25519|Diffie[- ]Hellman|DSA|MD5|SHA-?1|DES|3DES|RC4|ML-KEM|ML-DSA)\b"
)
