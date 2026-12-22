import pytest
from quantumguard_discovery.engine import scan

from quantumguard_agent.planner import build_plan
from quantumguard_agent.recipes import (Edit, EditError, RepoView, apply_edits, java_signature_to_mldsa,
                                        java_tls_hybrid_group, python_weak_hash_to_sha256)
from conftest import write

KEYGEN = """import java.security.*;
class S {
    KeyPair kp;
    S() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        kp = g.generateKeyPair();
    }
    byte[] sign(byte[] d) throws Exception {
        Signature s = Signature.getInstance("SHA256withRSA");
        s.initSign(kp.getPrivate()); s.update(d); return s.sign();
    }
}
"""


def run(recipe, root):
    return recipe(RepoView(root), scan(root).findings)


def test_self_contained_signer_is_migrated_and_key_size_removed(tmp_path):
    root = write(tmp_path, {"src/main/java/S.java": KEYGEN,
                            "pom.xml": "<project><properties><maven.compiler.source>1.8</maven.compiler.source>"
                                       "</properties></project>"})
    [change], refusals = run(java_signature_to_mldsa, root)
    assert not refusals
    apply_edits(root, change.edits)
    text = (root / "src/main/java/S.java").read_text()
    assert 'getInstance("ML-DSA-65")' in text and text.count("ML-DSA-65") == 2 and "initialize" not in text
    assert "<maven.compiler.source>25</maven.compiler.source>" in (root / "pom.xml").read_text()


@pytest.mark.parametrize("extra,reason", [
    ('    java.security.KeyFactory f;\n', "imports or loads keys"),
    ('    void e() throws Exception { javax.crypto.Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); }\n',
     "also encrypts"),
])
def test_signer_with_imported_keys_or_mixed_key_use_is_refused(tmp_path, extra, reason):
    root = write(tmp_path, {"src/main/java/S.java": KEYGEN.replace("    KeyPair kp;\n", "    KeyPair kp;\n" + extra)})
    changes, [refusal] = run(java_signature_to_mldsa, root)
    assert not changes and reason in refusal.reason


def test_signer_without_local_key_generation_is_refused(tmp_path):
    root = write(tmp_path, {"src/main/java/V.java": """import java.security.*;
class V { boolean v(PublicKey k, byte[] d, byte[] s) throws Exception {
    Signature x = Signature.getInstance("SHA256withECDSA"); x.initVerify(k); x.update(d); return x.verify(s); } }"""})
    changes, [refusal] = run(java_signature_to_mldsa, root)
    assert not changes and "key owner must migrate first" in refusal.reason


def test_shared_constant_used_elsewhere_is_refused(tmp_path):
    root = write(tmp_path, {
        "src/main/java/C.java": 'final class C { static final String SIG = "SHA256withRSA"; }',
        "src/main/java/S.java": KEYGEN.replace('Signature.getInstance("SHA256withRSA")', "Signature.getInstance(C.SIG)"),
        "src/main/java/Audit.java": 'class Audit { String alg() { return C.SIG; } }'})
    changes, [refusal] = run(java_signature_to_mldsa, root)
    assert not changes and "also used outside" in refusal.reason and "Audit.java" in refusal.reason


def test_tls_groups_get_the_hybrid_group_prepended_once(tmp_path):
    root = write(tmp_path, {"src/main/java/T.java": """class T { void a(javax.net.ssl.SSLParameters p) {
        p.setNamedGroups(new String[] {"x25519", "secp256r1"}); }
        void b(javax.net.ssl.SSLParameters p) { p.setNamedGroups(new String[] {"X25519MLKEM768", "x25519"}); } }"""})
    [change], _ = run(java_tls_hybrid_group, root)
    apply_edits(root, change.edits)
    text = (root / "src/main/java/T.java").read_text()
    assert text.count("X25519MLKEM768") == 2           # added to the first, the second already had it
    assert '{"X25519MLKEM768", "x25519", "secp256r1"}' in text


def test_python_hash_recipe_respects_usedforsecurity_false(tmp_path):
    root = write(tmp_path, {"app/h.py": "import hashlib\n"
                                        "def a(b): return hashlib.md5(b).hexdigest()\n"
                                        "def c(b): return hashlib.sha1(b, usedforsecurity=False).hexdigest()\n"
                                        "def d(b): return hashlib.new('sha1', b).hexdigest()\n"})
    [change], _ = run(python_weak_hash_to_sha256, root)
    apply_edits(root, change.edits)
    text = (root / "app/h.py").read_text()
    assert "hashlib.sha256(b)" in text and "hashlib.new('sha256', b)" in text
    assert "hashlib.sha1(b, usedforsecurity=False)" in text


def test_edits_are_all_or_nothing_and_stay_in_the_workspace(tmp_path):
    root = write(tmp_path, {"a.txt": "one\ntwo\n", "b.txt": "three\n"})
    with pytest.raises(EditError):
        apply_edits(root, [Edit("a.txt", 1, "one", "ONE"), Edit("b.txt", 1, "missing", "x")])
    assert (root / "a.txt").read_text() == "one\ntwo\n"      # first edit was not written either
    (root / "sub").mkdir()
    with pytest.raises(EditError, match="outside the workspace"):
        apply_edits(root / "sub", [Edit("../a.txt", 1, "one", "x")])


def test_plan_for_the_ledger_sample(ledger):
    plan = build_plan(RepoView(ledger), scan(ledger).findings)
    by = {(i.path.split("/")[-1], i.line, i.algorithm): i.decision for i in plan.items}
    assert by[("LedgerSigner.java", 14, "RSA-3072")] == "AUTO_PATCH"
    assert by[("ArchiveKeyWrapper.java", 17, "RSA")] == "PLAN_ONLY"
    assert by[("application.properties", 2, "RS256")] == "BLOCKED"
    assert by[("EntryChecksum.java", 15, "SHA-1")] == "AUTO_PATCH"
    assert by[("ArchiveKeyWrapperTest.java", 14, "RSA-3072")] == "NO_ACTION"
    assert sorted(c.recipe for c in plan.changes) == ["java.hash.sha-256", "java.signature.ml-dsa", "java.tls.hybrid-group"]
