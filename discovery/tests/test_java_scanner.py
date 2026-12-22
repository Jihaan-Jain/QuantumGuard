from conftest import active


def _one(report):
    a = active(report)
    assert len(a) == 1, [f.to_dict() for f in a]
    return a[0]


def test_literal_keygen_with_key_size(repo):
    f = _one(repo({"src/K.java": """
class K { void g() throws Exception {
    java.security.KeyPairGenerator g = java.security.KeyPairGenerator.getInstance("RSA");
    g.initialize(4096);
}}"""}))
    assert (f.algorithm, f.key_size, f.operation.value, f.resolution.value) == ("RSA", 4096, "KEYGEN", "LITERAL")
    assert f.confidence == 1.0 and f.symbol == "K.g"


def test_cross_file_constant_and_static_import(repo):
    r = repo({
        "src/a/Algs.java": 'package a; public final class Algs { public static final String SIG = "SHA384with" + "ECDSA"; }',
        "src/b/S.java": """package b;
import static a.Algs.SIG;
class S { void s() throws Exception { java.security.Signature x = java.security.Signature.getInstance(SIG); } }""",
    })
    f = _one(r)
    assert (f.algorithm, f.hash, f.resolution.value) == ("ECDSA", "SHA-384", "CONSTANT")


def test_dynamic_algorithm_is_unresolved_not_guessed(repo):
    f = _one(repo({"src/D.java": """
class D { byte[] h(String alg, byte[] d) throws Exception {
    return java.security.MessageDigest.getInstance(alg).digest(d); } }"""}))
    assert f.algorithm is None
    assert f.resolution.value == "UNRESOLVED" and f.needs_review and f.confidence == 0.0


def test_conflicting_constant_values_are_not_resolved(repo):
    f = _one(repo({"src/C.java": """
class C {
  void a() { String alg = "RSA"; }
  void b() throws Exception { String alg = "EC"; java.security.KeyFactory.getInstance(alg); }
}"""}))
    assert f.resolution.value == "UNRESOLVED"


def test_comments_and_strings_are_not_active_usage(repo):
    r = repo({"src/N.java": """
// TODO migrate RSA signatures
class N {
  /* ECDSA was considered */
  void log() { System.out.println("RSA key rotated"); String s = "SHA256withRSA"; }
}"""})
    assert active(r) == []
    comments = [f for f in r.findings if f.usage_kind.value == "COMMENT"]
    assert sorted(f.algorithm for f in comments) == ["ECDSA", "RSA"]


def test_cipher_and_signature_direction(repo):
    r = repo({"src/X.java": """
import javax.crypto.Cipher; import java.security.Signature;
class X {
  void d(java.security.Key k) throws Exception { Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding"); c.init(Cipher.DECRYPT_MODE, k); }
  void v(java.security.PublicKey k) throws Exception { Signature s = Signature.getInstance("SHA256withRSA"); s.initVerify(k); }
}"""})
    ops = {f.api: f.operation.value for f in active(r)}
    assert ops == {"Cipher.getInstance": "DECRYPT", "Signature.getInstance": "VERIFY"}


def test_field_engine_initialized_in_other_method(repo):
    f = _one(repo({"src/F.java": """
import java.security.KeyPairGenerator;
class F {
  private KeyPairGenerator kpg;
  F() throws Exception { this.kpg = KeyPairGenerator.getInstance("RSA"); }
  void setup() { kpg.initialize(3072); }
}"""}))
    assert f.key_size == 3072


def test_jdk24_ml_kem_and_ml_dsa(repo):
    r = repo({"src/P.java": """
import java.security.*; import java.security.spec.NamedParameterSpec;
class P { void p() throws Exception {
  KeyPairGenerator a = KeyPairGenerator.getInstance("ML-KEM"); a.initialize(NamedParameterSpec.ML_KEM_768);
  KeyPairGenerator b = KeyPairGenerator.getInstance("ML-DSA-87");
}}"""})
    labels = sorted(f.label for f in active(r))
    assert labels == ["ML-DSA-87", "ML-KEM-768"]
    assert all(f.quantum_status.value == "PQC_STANDARD" for f in active(r))


def test_jwt_libraries(repo):
    r = repo({"src/J.java": """
import com.nimbusds.jose.*; import com.auth0.jwt.algorithms.Algorithm;
class J { void j(Object pub, Object priv) {
  JWSHeader h = new JWSHeader(JWSAlgorithm.ES256);
  Algorithm a = Algorithm.RSA256(null, null);
  JWEHeader e = new JWEHeader(JWEAlgorithm.RSA_OAEP_256, null);
}}"""})
    got = sorted((f.algorithm, f.raw_algorithm) for f in active(r))
    assert got == [("ECDSA", "ES256"), ("RSA", "RS256"), ("RSA", "RSA_OAEP_256")]


def test_test_code_is_labelled(repo):
    r = repo({"src/test/java/KTest.java": 'class KTest { void t() throws Exception { java.security.KeyPairGenerator.getInstance("RSA"); } }'})
    assert _one(r).context.value == "TEST"


def test_parse_errors_do_not_stop_scan(repo):
    r = repo({"src/Bad.java": 'class Bad { void x( { java.security.MessageDigest.getInstance("MD5"); }',
              "src/Good.java": 'class Good { void x() throws Exception { java.security.MessageDigest.getInstance("SHA-1"); } }'})
    algs = {f.algorithm for f in active(r)}
    assert "SHA-1" in algs
    assert r.errors == []


def test_cross_file_constant_resolves_in_defining_class_scope(repo):
    # Algs.SIG refers to Algs.BASE; the scanning file has its own unrelated BASE which must not be used.
    r = repo({
        "src/a/Algs.java": 'package a; public final class Algs { static final String BASE = "SHA256"; '
                           'public static final String SIG = BASE + "withECDSA"; }',
        "src/b/S.java": 'package b; class S { static final String BASE = "MD5"; void s() throws Exception { '
                        'java.security.Signature.getInstance(a.Algs.SIG); } }',
    })
    f = _one(r)
    assert (f.algorithm, f.hash) == ("ECDSA", "SHA-256")


def test_scanner_keeps_no_syntax_trees_between_passes(repo):
    from quantumguard_discovery.scanners.java import JavaScanner
    s = JavaScanner()
    assert not any(isinstance(v, dict) and v and "Node" in type(next(iter(v.values()))).__name__
                   for v in vars(s).values())


ENUM_SRC = """
import java.security.*;
enum Alg {
    RSA_2048("RSA", 2048), P256("EC", 256), MLDSA("ML-DSA-65", 0);
    private final String jca;
    private final int bits;
    Alg(String jca, int bits) { this.jca = jca; this.bits = bits; }
    KeyPairGenerator gen() throws Exception { return KeyPairGenerator.getInstance(jca); }
    Signature sig() throws Exception {
        return switch (this) {
            case RSA_2048 -> Signature.getInstance("SHA256withRSA");
            case P256, MLDSA -> Signature.getInstance(jca);
        };
    }
    KeyPairGenerator shadow(String jca) throws Exception { return KeyPairGenerator.getInstance(jca); }
}
"""


def _alts(report, line):
    return sorted(f.label for f in active(report) if f.line == line)


def test_enum_field_resolves_to_every_constant_value(repo):
    r = repo({"Alg.java": ENUM_SRC})
    assert _alts(r, 8) == ["EC", "ML-DSA-65", "RSA"]
    f = next(f for f in active(r) if f.line == 8)
    assert f.resolution.value == "CONSTANT" and "one of 3 values of enum field Alg.jca" in f.notes[0]


def test_switch_on_this_restricts_values_to_the_case_labels(repo):
    assert _alts(repo({"Alg.java": ENUM_SRC}), 12) == ["EC", "ML-DSA-65"]


def test_parameter_with_the_field_name_is_not_the_field(repo):
    r = repo({"Alg.java": ENUM_SRC})
    [f] = [f for f in active(r) if f.line == 15]
    assert f.resolution.value == "UNRESOLVED"


def test_enum_with_an_unknown_constant_argument_stays_unresolved(repo):
    src = """enum E { A("RSA"), B(System.getenv("ALG"));
        private final String a; E(String a) { this.a = a; }
        Object k() throws Exception { return java.security.KeyPairGenerator.getInstance(a); } }"""
    [f] = active(repo({"E.java": src}))
    assert f.resolution.value == "UNRESOLVED"     # the set would be incomplete: never guess


def test_nested_class_field_is_not_resolved_from_the_outer_enum(repo):
    src = """enum E { A("RSA"); private final String a; E(String a) { this.a = a; }
        static class Inner { String a; Object k() throws Exception {
            return java.security.KeyPairGenerator.getInstance(a); } } }"""
    [f] = active(repo({"E.java": src}))
    assert f.resolution.value == "UNRESOLVED"


def test_tls_named_groups_are_inventoried_per_group(repo):
    src = """import javax.net.ssl.*;
    class T { void a(SSLParameters p) { p.setNamedGroups(new String[] {"X25519MLKEM768", "x25519"}); }
              void b(SSLParameters p) { p.setNamedGroups(new String[] {"x25519", "secp256r1"}); }
              void c() { System.setProperty("jdk.tls.namedGroups", "SecP384r1MLKEM1024,secp384r1"); }
              void d(SSLParameters p, String[] g) { p.setNamedGroups(g); } }"""
    r = repo({"T.java": src})
    by_line = {}
    for f in active(r):
        by_line.setdefault(f.line, []).append(f)
    assert sorted((f.raw_algorithm, f.quantum_status.value) for f in by_line[2]) == [
        ("X25519MLKEM768", "PQC_STANDARD"), ("x25519", "QUANTUM_VULNERABLE")]
    assert not any("harvest-now" in n for f in by_line[2] for n in f.notes)      # a PQ group is offered
    assert all(any("harvest-now" in n for n in f.notes) for f in by_line[3])     # classical only: flagged
    assert sorted(f.parameter_set or f.raw_algorithm for f in by_line[4]) == ["ML-KEM-1024", "secp384r1"]
    [dyn] = by_line[5]
    assert dyn.resolution.value == "UNRESOLVED"


def test_dhkem_is_quantum_vulnerable(repo):
    [f] = active(repo({"K.java": 'class K { Object k() throws Exception { return javax.crypto.KEM.getInstance("DHKEM"); } }'}))
    assert (f.quantum_status.value, str(f.primitive)) == ("QUANTUM_VULNERABLE", "kem")


def test_tls_protocol_versions_are_inventoried(repo):
    src = """class P { void a(javax.net.ssl.SSLParameters p) { p.setProtocols(new String[] {"TLSv1.3", "TLSv1.1"}); }
              void b(javax.net.ssl.SSLEngine e, String[] v) { e.setEnabledProtocols(v); e.setProtocols(v); }
              void c(Foo f) { f.setProtocols(new String[] {"h2", "http/1.1"}); } }"""
    fs = active(repo({"P.java": src}))
    got = sorted((f.line, f.raw_algorithm, f.quantum_status.value) for f in fs)
    assert got == [(1, "TLSv1.1", "CLASSICALLY_WEAK"), (1, "TLSv1.3", "CONTEXT_DEPENDENT"), (2, None, "UNKNOWN")]
