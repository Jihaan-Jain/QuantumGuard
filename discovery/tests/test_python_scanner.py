from conftest import active


def test_import_aliases_are_resolved(repo):
    r = repo({"app.py": """
import hashlib as h
from Cryptodome.PublicKey import RSA as R
from cryptography.hazmat.primitives.asymmetric import rsa as pk
h.md5(b"x")
R.generate(bits=4096)
pk.generate_private_key(65537, 2048)
"""})
    got = sorted((f.algorithm, f.key_size) for f in active(r))
    assert got == [("MD5", None), ("RSA", 2048), ("RSA", 4096)]


def test_unimported_names_do_not_match(repo):
    # `rsa` here is a local object, not the cryptography module: no finding.
    r = repo({"app.py": "rsa = object()\nrsa.generate_private_key(65537, 2048)\nhashlib.md5(b'')\n"})
    assert active(r) == []


def test_hash_parameters_fold_into_parent(repo):
    r = repo({"app.py": """
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
def enc(pub, data):
    return pub.encrypt(data, padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                                          algorithm=hashes.SHA256(), label=None))
def dig(d):
    h = hashes.Hash(hashes.SHA512()); h.update(d); return h.finalize()
"""})
    got = sorted((f.algorithm, f.padding, f.hash) for f in active(r))
    assert got == [("RSA", "OAEP", "SHA-256"), ("SHA-512", None, None)]


def test_jwt_algorithms(repo):
    r = repo({"app.py": """
import jwt
jwt.decode(t, k, algorithms=["PS256", "EdDSA"])
jwt.encode({}, k)
jwt.decode(t, k, algorithms=allowed)
"""})
    by = sorted((f.raw_algorithm or "?", f.resolution.value) for f in active(r))
    assert by == [("?", "UNRESOLVED"), ("EdDSA", "LITERAL"), ("HS256", "API_IMPLIED"), ("PS256", "LITERAL")]


def test_cipher_mode_from_cryptography_cipher(repo):
    r = repo({"app.py": """
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
Cipher(algorithms.AES(key), modes.ECB())
"""})
    f, = active(r)
    assert (f.algorithm, f.mode, f.quantum_status.value) == ("AES", "ECB", "CLASSICALLY_WEAK")


def test_comments_vs_strings(repo):
    r = repo({"app.py": '# uses RSA today\nMSG = "RSA rotated"\nprint("ECDSA")\n'})
    assert active(r) == []
    assert [f.algorithm for f in r.findings if f.usage_kind.value == "COMMENT"] == ["RSA"]


def test_syntax_error_is_reported_not_fatal(repo):
    r = repo({"bad.py": "def x(:\n", "good.py": "import hashlib\nhashlib.sha1(b'')\n"})
    assert [e.path for e in r.errors] == ["bad.py"]
    assert [f.algorithm for f in active(r)] == ["SHA-1"]


def test_imports_are_separate_from_usage(repo):
    r = repo({"app.py": "from cryptography.hazmat.primitives.asymmetric import rsa\n"})
    assert active(r) == []
    assert [f.usage_kind.value for f in r.findings] == ["IMPORT"]
