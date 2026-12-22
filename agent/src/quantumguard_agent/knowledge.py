"""What to migrate to, and what is known to work, with the evidence for each claim.

Every claim cites either a test or measurement in this repository (pqc-lab, agent sandbox) or a published standard.
Nothing here is decided by ML. Findings are mapped to a category deterministically from the engine's fields.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from quantumguard_discovery.models import Finding


class Category(str, Enum):
    SIGNATURE = "signature"
    KEY_TRANSPORT = "key-transport"
    KEY_AGREEMENT = "key-agreement"
    TLS_GROUPS = "tls-key-exchange-groups"
    JWT = "jwt"
    WEAK_HASH = "weak-hash"
    WEAK_CIPHER = "weak-cipher"
    KEY_MATERIAL = "key-material"
    OTHER = "other"


class Decision(str, Enum):
    AUTO_PATCH = "AUTO_PATCH"      # a recipe can change it here; tests and a rescan must confirm
    PLAN_ONLY = "PLAN_ONLY"        # migration is possible but needs human design work (formats, partners, data)
    BLOCKED = "BLOCKED"            # an external dependency is not ready (library, CA, partner, vendor)
    NO_ACTION = "NO_ACTION"        # test-only code, or already post-quantum / quantum-resistant


@dataclass(frozen=True)
class Evidence:
    claim: str
    source: str          # repository path of a test/measurement, or a standard


@dataclass(frozen=True)
class Guidance:
    category: Category
    target: str
    summary: str
    steps: tuple[str, ...]
    evidence: tuple[Evidence, ...] = field(default_factory=tuple)
    min_runtime: str | None = None


GUIDANCE: dict[Category, Guidance] = {
    Category.SIGNATURE: Guidance(
        Category.SIGNATURE, "ML-DSA-65 (FIPS 204)",
        "Replace RSA/ECDSA/EdDSA signatures with ML-DSA-65.",
        ("Switch KeyPairGenerator and Signature to \"ML-DSA-65\"; ML-DSA has no key size to initialize.",
         "Signatures grow to 3,309 bytes and public keys to 1,952 bytes: check every field, column, header and "
         "cookie that stores them.",
         "Every verifier of these signatures must run JDK 24+ (or Bouncy Castle 1.79+) before the signer switches.",
         "Python: cryptography 51 provides MLDSA65PrivateKey.generate()/sign(data) (no padding or hash arguments)."),
        (Evidence("JDK 24+ SUN provider implements ML-DSA-44/65/87; JDK 17 throws NoSuchAlgorithmException",
                  "docs/PQC_LAB.md (failure case 5), JEP 497"),
         Evidence("JDK and Bouncy Castle 1.82 verify each other's ML-DSA signatures",
                  "pqc-lab/src/test/java/dev/quantumguard/pqclab/InteropTest.java"),
         Evidence("Signature 3,309 bytes, public key 1,952 bytes (ML-DSA-65)",
                  "pqc-lab/src/test/java/dev/quantumguard/pqclab/JwsTest.java, FIPS 204 Table 2"),
         Evidence("ML-DSA-65 signs in 568 µs vs 808 µs for RSA-2048; verifies in 144 µs vs 29 µs",
                  "pqc-lab/reports/jmh-results.json"),
         Evidence("cryptography 51.0.1 (OpenSSL 4.1.1) ML-DSA-65 sign/verify round trip, 3,309-byte signature",
                  "agent sandbox image qg-sandbox-python:1 (agent/sandbox/python/requirements.txt)")),
        "JDK 24+"),
    Category.KEY_TRANSPORT: Guidance(
        Category.KEY_TRANSPORT, "Hybrid X25519 + ML-KEM-768 (FIPS 203)",
        "Replace RSA key wrapping/encryption with a hybrid KEM envelope.",
        ("Use DHKEM(X25519) and ML-KEM-768 together and derive the data key from both shared secrets.",
         "The wire format changes (1,148 bytes overhead vs 384 for RSA-3072): version the envelope and keep "
         "RSA unwrap for existing data during the transition.",
         "Recipients publish ML-KEM public keys (1,184 bytes raw for ML-KEM-768): key distribution changes.",
         "Reference implementation: pqc-lab/src/main/java/dev/quantumguard/pqclab/kem/HybridKem.java."),
        (Evidence("Hybrid envelope stays secret if either X25519 or ML-KEM is broken",
                  "pqc-lab/src/test/java/dev/quantumguard/pqclab/KemTest.java"),
         Evidence("JDK and Bouncy Castle agree on raw ML-KEM secrets; BC applies a KDF unless withNoKdf()",
                  "pqc-lab/src/test/java/dev/quantumguard/pqclab/KemTest.java"),
         Evidence("ML-KEM-768 decapsulation ~118 µs vs ~5,056 µs RSA-3072 OAEP unwrap",
                  "pqc-lab/reports/jmh-kem-results.json")),
        "JDK 24+"),
    Category.KEY_AGREEMENT: Guidance(
        Category.KEY_AGREEMENT, "Hybrid X25519 + ML-KEM-768",
        "Replace (EC)DH / X25519 key agreement with a hybrid KEM.",
        ("Both sides change protocol: this is a coordinated, versioned rollout.",
         "Keep the classical half in the hybrid until ML-KEM has longer deployment history."),
        (Evidence("JDK KEM API: DHKEM and ML-KEM interoperate in one envelope",
                  "pqc-lab/src/test/java/dev/quantumguard/pqclab/KemTest.java"),),
        "JDK 24+"),
    Category.TLS_GROUPS: Guidance(
        Category.TLS_GROUPS, "X25519MLKEM768 first, classical groups kept",
        "Offer the hybrid post-quantum TLS group first; keep classical groups so older peers still connect.",
        ("Prepend \"X25519MLKEM768\" to the named groups; do not remove the classical ones yet.",
         "Effective only on a runtime that implements the group: present in Temurin 25.0.5.1, absent in 25.0.4.1.",
         "Older runtimes silently ignore the name in setNamedGroups; but jdk.tls.namedGroups listing ONLY "
         "unknown groups crashes TLS initialisation.",
         "Peers that only offer classical groups still negotiate classical key exchange, silently: inventory "
         "clients before enforcing hybrid-only."),
        (Evidence("JDK 25.0.5.1 offers X25519MLKEM768 first by default; hybrid-only server rejects classical-only "
                  "client; default server falls back to x25519 without warning",
                  "pqc-lab/src/test/java/dev/quantumguard/pqclab/HybridTlsTest.java"),
         Evidence("Temurin 25.0.4.1 default groups do not include X25519MLKEM768; unknown names accepted by "
                  "setNamedGroups; jdk.tls.namedGroups=X25519MLKEM768 alone throws ExceptionInInitializerError",
                  "docs/AGENT.md (sandbox runtime checks)")),
        "Temurin 25.0.5.1 (verified)"),
    Category.JWT: Guidance(
        Category.JWT, "ML-DSA-65 JWS (RFC 9964)",
        "JWT signing algorithms RS*/PS*/ES*/EdDSA are quantum-vulnerable; ML-DSA JWS is standardised but library "
        "support is the blocker.",
        ("Check the JOSE library: Nimbus JOSE+JWT 10.5 rejects ML-DSA tokens and AKP keys.",
         "ML-DSA-65 tokens are 4,666 characters: Tomcat's 8 KB header limit leaves 2,527 bytes for claims; cookies "
         "over 4,096 bytes break.",
         "Hybrid (RS256 + ML-DSA) JWS JSON is not a valid bearer token; use it for service-to-service messages.",
         "Plan a verifier cutoff date: hybrid only protects once verifiers require the PQC signature."),
        (Evidence("Nimbus 10.5: 'Unsupported JWS algorithm: ML-DSA-65', 'Unsupported key type \"kty\" parameter: AKP'",
                  "pqc-lab/src/test/java/dev/quantumguard/pqclab/InteropTest.java"),
         Evidence("Lab JOSE passes the RFC 9964 Appendix A test vectors",
                  "pqc-lab/src/test/java/dev/quantumguard/pqclab/Rfc9964VectorsTest.java"),
         Evidence("Header limits and stripping attack measured",
                  "pqc-lab/src/test/java/dev/quantumguard/pqclab/LabHttpIT.java, VerifierPolicyTest.java"))),
    Category.WEAK_HASH: Guidance(
        Category.WEAK_HASH, "SHA-256",
        "MD5 and SHA-1 are broken for collision resistance today, independent of quantum computers.",
        ("Replace with SHA-256 (or SHA3-256).",
         "Digests change length (SHA-1 20 bytes → SHA-256 32 bytes): stored or exchanged digests must be "
         "recomputed or dual-read during a transition."),
        (Evidence("SHA-1 collision (SHAttered, 2017); NIST SP 800-131A Rev. 2 disallows SHA-1 for signatures",
                  "NIST SP 800-131A Rev. 2"),)),
    Category.WEAK_CIPHER: Guidance(
        Category.WEAK_CIPHER, "AES-256-GCM",
        "Classically broken ciphers or modes (DES, 3DES, RC4, ECB) must be replaced now.",
        ("Encrypted data at rest must be re-encrypted: needs a data migration, not just a code change.",),
        (Evidence("NIST SP 800-131A Rev. 2 disallows DES/2TDEA; ECB leaks plaintext patterns", "NIST SP 800-131A Rev. 2"),)),
    Category.KEY_MATERIAL: Guidance(
        Category.KEY_MATERIAL, "ML-DSA certificates / keys",
        "Keys and certificates on disk are issued by someone else: the CA or partner has to move first.",
        ("Inventory issuers; check whether the CA can issue ML-DSA certificates (RFC 9881 defines the X.509 encoding).",
         "Remove private keys committed to the repository regardless of algorithm."),
        (Evidence("ML-DSA in X.509 is specified by RFC 9881", "RFC 9881"),)),
}


def categorize(f: Finding) -> Category:
    fam = (f.algorithm or "").upper()
    prim = str(f.primitive or "")
    status = f.quantum_status.value
    if f.rule_id.startswith("keymaterial."):
        return Category.KEY_MATERIAL
    if f.rule_id == "java.tls.named-groups":
        return Category.TLS_GROUPS
    if f.operation.value == "JWT" or (f.rule_id == "config.algorithm" and "jw" in (f.api or "").lower()):
        return Category.JWT
    if status == "CLASSICALLY_WEAK":
        return Category.WEAK_HASH if prim in ("hash", "mac") or fam in ("MD5", "SHA-1", "MD4", "MD2") \
            else Category.WEAK_CIPHER
    if prim == "signature" or f.rule_id.endswith(".Signature"):
        return Category.SIGNATURE
    if prim in ("kem",) and status == "QUANTUM_VULNERABLE":
        return Category.KEY_TRANSPORT
    if prim == "key-agree" or f.rule_id.endswith(".KeyAgreement"):
        return Category.KEY_AGREEMENT
    if fam == "RSA" and (f.rule_id.endswith(".Cipher") or prim == "pke"):
        return Category.KEY_TRANSPORT
    if f.rule_id.endswith(".KeyPairGenerator") and fam in ("RSA", "EC", "ED25519", "DSA"):
        return Category.SIGNATURE        # refined by the recipe preconditions (signing vs. encryption use)
    return Category.OTHER
