"""Repository content is untrusted: these tests pin down the scanner's safety properties."""
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from conftest import active


def test_scanned_code_is_never_executed(repo, tmp_path):
    marker = tmp_path / "PWNED"
    r = repo({"evil.py": f"open({str(marker)!r}, 'w').write('x')\nimport hashlib\nhashlib.md5(b'')\n",
              "conftest.py": f"open({str(marker)!r}, 'w').write('x')\n"})
    assert not marker.exists()
    assert [f.algorithm for f in active(r)] == ["MD5"]


def test_symlinks_are_not_followed(repo, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside")
    (outside / "Secret.java").write_text('class S { void x() throws Exception { java.security.MessageDigest.getInstance("MD5"); } }')
    r = repo({"README.md": "x"})
    os.symlink(outside, repo.root / "linked_dir")
    os.symlink(outside / "Secret.java", repo.root / "Linked.java")
    from quantumguard_discovery.engine import scan
    r = scan(repo.root)
    assert active(r) == []
    assert {s.reason for s in r.skipped} == {"symlink not followed"}


def test_oversized_and_binary_files_are_skipped(repo):
    r = repo({"big.py": "import hashlib\n" + "x = 1\n" * 50_000, "bin.py": b"\x00\x01hashlib.md5()"}, max_bytes=100_000)
    reasons = {s.path: s.reason for s in r.skipped}
    assert "larger than" in reasons["big.py"] and reasons["bin.py"] == "binary content"


def test_private_key_material_is_never_echoed(repo):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    r = repo({"conf/id.pem": pem})
    f, = r.findings
    assert (f.usage_kind.value, f.algorithm, f.key_size) == ("KEY_MATERIAL", "RSA", 2048)
    body = pem.decode().splitlines()[1]
    dumped = str(f.to_dict())
    assert body not in dumped and "BEGIN" not in dumped
    assert any("COMMITTED" in n for n in f.notes)


def test_keystores_are_not_opened(repo):
    r = repo({"conf/server.p12": b"\x30\x82\x01\x00not-really-a-keystore"})
    f, = r.findings
    assert f.resolution.value == "UNRESOLVED" and f.needs_review


def test_secret_config_values_are_not_inspected(repo):
    r = repo({"application.properties": "jwt.secret=RS256\nssl.key-password=TLSv1\njwt.algorithm=PS256\n"})
    assert [(f.raw_algorithm, f.line) for f in r.findings] == [("PS256", 3)]


def test_malicious_pom_entities_are_not_resolved(repo):
    pom = """<?xml version="1.0"?>
<!DOCTYPE project [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<project><dependencies><dependency><groupId>org.bouncycastle</groupId>
<artifactId>bcprov-jdk18on</artifactId><version>&xxe;</version></dependency></dependencies></project>"""
    r = repo({"pom.xml": pom})
    assert "root:" not in str([f.to_dict() for f in r.findings])
