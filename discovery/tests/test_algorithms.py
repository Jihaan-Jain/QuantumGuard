import pytest

from quantumguard_discovery.algorithms import QuantumStatus as Q
from quantumguard_discovery.algorithms import classify


@pytest.mark.parametrize("raw,family,status", [
    ("RSA", "RSA", Q.QUANTUM_VULNERABLE),
    ("RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "RSA", Q.QUANTUM_VULNERABLE),
    ("SHA256withRSA", "RSA", Q.QUANTUM_VULNERABLE),
    ("SHA384withECDSA", "ECDSA", Q.QUANTUM_VULNERABLE),
    ("SHA256withRSAandMGF1", "RSA", Q.QUANTUM_VULNERABLE),
    ("EC", "EC", Q.QUANTUM_VULNERABLE),
    ("ECDH", "ECDH", Q.QUANTUM_VULNERABLE),
    ("DiffieHellman", "DH", Q.QUANTUM_VULNERABLE),
    ("Ed25519", "Ed25519", Q.QUANTUM_VULNERABLE),
    ("X25519", "X25519", Q.QUANTUM_VULNERABLE),
    ("MD5", "MD5", Q.CLASSICALLY_WEAK),
    ("SHA-1", "SHA-1", Q.CLASSICALLY_WEAK),
    ("SHA1", "SHA-1", Q.CLASSICALLY_WEAK),
    ("SHA-256", "SHA-256", Q.QUANTUM_RESISTANT),
    ("sha3_256".replace("_", "-"), "SHA3-256", Q.QUANTUM_RESISTANT),
    ("SHA-512/256", "SHA-512/256", Q.QUANTUM_RESISTANT),
    ("AES/GCM/NoPadding", "AES", Q.QUANTUM_RESISTANT),
    ("AES/ECB/PKCS5Padding", "AES", Q.CLASSICALLY_WEAK),
    ("DESede", "3DES", Q.CLASSICALLY_WEAK),
    ("RC4", "RC4", Q.CLASSICALLY_WEAK),
    ("HmacSHA256", "HMAC", Q.QUANTUM_RESISTANT),
    ("HmacMD5", "HMAC", Q.CLASSICALLY_WEAK),
    ("PBKDF2WithHmacSHA256", "PBKDF2", Q.QUANTUM_RESISTANT),
    ("RS256", "RSA", Q.QUANTUM_VULNERABLE),
    ("PS512", "RSA", Q.QUANTUM_VULNERABLE),
    ("ES256", "ECDSA", Q.QUANTUM_VULNERABLE),
    ("HS256", "HMAC", Q.QUANTUM_RESISTANT),
    ("none", "none", Q.CLASSICALLY_WEAK),
    ("TLSv1.3", "TLS", Q.CONTEXT_DEPENDENT),
    ("TLSv1", "TLS", Q.CLASSICALLY_WEAK),
    ("SSLv3", "TLS", Q.CLASSICALLY_WEAK),
    ("ML-KEM", "ML-KEM", Q.PQC_STANDARD),
    ("ML-KEM-768", "ML-KEM", Q.PQC_STANDARD),
    ("ML-DSA-65", "ML-DSA", Q.PQC_STANDARD),
    ("SLH-DSA", "SLH-DSA", Q.PQC_STANDARD),
    ("Kyber", "Kyber", Q.PQC_PRESTANDARD),
    ("secp256r1", "EC", Q.QUANTUM_VULNERABLE),
])
def test_classify(raw, family, status):
    info = classify(raw)
    assert info is not None, raw
    assert (info.family, info.status) == (family, status)


def test_rsa_transformation_details():
    info = classify("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
    assert info.padding == "OAEP"
    assert info.mode is None  # "ECB" is a JCA naming artefact for RSA


def test_parameter_sets():
    assert classify("ML-DSA-65").parameter_set == "ML-DSA-65"
    assert classify("RS256").hash == "SHA-256"
    assert classify("ES384").curve == "secp384r1"


@pytest.mark.parametrize("raw", ["", "hello", "PKCS12", "UTF-8", "Bearer", "2048"])
def test_non_algorithms_are_not_classified(raw):
    assert classify(raw) is None


@pytest.mark.parametrize("raw,family,status", [
    ("Camellia", "Camellia", Q.QUANTUM_RESISTANT),
    ("SEED", "SEED", Q.QUANTUM_RESISTANT),
    ("AESWrap_128", "AES", Q.QUANTUM_RESISTANT),
    ("RIPEMD160", "RIPEMD-160", Q.QUANTUM_RESISTANT),
    ("WHIRLPOOL", "Whirlpool", Q.QUANTUM_RESISTANT),
    ("SHA256withECDSAinP1363Format", "ECDSA", Q.QUANTUM_VULNERABLE),
])
def test_algorithms_found_unrecognised_in_the_corpus(raw, family, status):
    info = classify(raw)
    assert info is not None and info.family == family and info.status == status


@pytest.mark.parametrize("raw,param", [("ML_DSA_65", "ML-DSA-65"), ("MLDSA65", "ML-DSA-65"), ("ML-DSA-44", "ML-DSA-44"),
                                       ("ML_KEM_768", "ML-KEM-768"), ("SLH_DSA_SHA2_128s", "SLH-DSA-SHA2-128S")])
def test_pqc_parameter_set_survives_every_spelling(raw, param):
    info = classify(raw)
    assert info.status == Q.PQC_STANDARD and info.parameter_set == param


@pytest.mark.parametrize("raw,family,status,param", [
    ("X25519MLKEM768", "ML-KEM", "PQC_STANDARD", "ML-KEM-768"),
    ("SecP256r1MLKEM768", "ML-KEM", "PQC_STANDARD", "ML-KEM-768"),
    ("SecP384r1MLKEM1024", "ML-KEM", "PQC_STANDARD", "ML-KEM-1024"),
    ("X25519Kyber768Draft00", "Kyber", "PQC_PRESTANDARD", "X25519Kyber768Draft00"),
    ("ffdhe2048", "DH", "QUANTUM_VULNERABLE", "ffdhe2048"),
    ("DHKEM", "DHKEM", "QUANTUM_VULNERABLE", None),
])
def test_tls_named_groups_and_kems(raw, family, status, param):
    info = classify(raw)
    assert (info.family, info.status.value, info.parameter_set) == (family, status, param)
