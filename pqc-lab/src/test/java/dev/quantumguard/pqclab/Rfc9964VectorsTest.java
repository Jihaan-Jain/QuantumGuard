package dev.quantumguard.pqclab;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.quantumguard.pqclab.jose.Jwk;
import dev.quantumguard.pqclab.jose.Jws;
import dev.quantumguard.pqclab.jose.SigningKey;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** The lab's JOSE layer against the published RFC 9964 Appendix A.1 test vectors (not our own output). */
class Rfc9964VectorsTest {
    static Map<String, Map<String, Object>> vectors;

    @BeforeAll
    static void load() throws Exception {
        try (InputStream in = Rfc9964VectorsTest.class.getResourceAsStream("/rfc9964/jose-vectors.json")) {
            vectors = new ObjectMapper().readValue(in, new TypeReference<>() { });
        }
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> jwk(String figure) {
        return new LinkedHashMap<>((Map<String, Object>) vectors.get(figure).get("jwk"));
    }

    static Map<String, Object> publicJwk(String figure) {
        Map<String, Object> m = jwk(figure);
        m.remove("priv");
        return m;
    }

    static byte[] hex(String figure, String field) {
        return HexFormat.of().parseHex((String) vectors.get(figure).get(field));
    }

    @ParameterizedTest
    @CsvSource({"ML_DSA_44, ML-DSA-44", "ML_DSA_65, ML-DSA-65", "ML_DSA_87, ML-DSA-87"})
    void weVerifyTheRfcSignatureWithTheRfcKey(String figure, String alg) {
        SigningKey.VerificationKey key = Jwk.fromJwk(publicJwk(figure));
        assertThat(key.alg().joseName()).isEqualTo(alg);

        Jws.Parsed jws = Jws.parse((String) vectors.get(figure).get("jws"));
        Jws.Part part = jws.parts().getFirst();
        assertThat(part.header()).containsEntry("alg", alg).containsEntry("kid", publicJwk(figure).get("kid"));
        assertThat(part.signingInput()).isEqualTo(hex(figure, "raw_to_be_signed"));
        assertThat(part.signature()).isEqualTo(hex(figure, "raw_signature"));
        assertThat(Jws.verify(key, part)).isTrue();

        byte[] input = part.signingInput().clone();
        input[input.length - 1] ^= 1;
        assertThat(Jws.verify(key, new Jws.Part(part.header(), input, part.signature()))).isFalse();
        System.out.printf("[rfc9964] %s payload: %s%n", alg, new String(jws.payload(), StandardCharsets.UTF_8));
    }

    @ParameterizedTest
    @CsvSource({"ML_DSA_44", "ML_DSA_65", "ML_DSA_87"})
    void ourExportReproducesTheRfcJwkAndItsThumbprintIsTheRfcKid(String figure) {
        Map<String, Object> rfc = publicJwk(figure);
        Map<String, Object> ours = Jwk.toJwk(Jwk.fromJwk(rfc));
        assertThat(ours).containsEntry("kty", "AKP").containsEntry("alg", rfc.get("alg")).containsEntry("pub", rfc.get("pub"));
        assertThat(Jwk.thumbprint(ours)).isEqualTo(rfc.get("kid"));        // RFC 9964 §6 + RFC 7638
    }

    @ParameterizedTest
    @CsvSource({"ML_DSA_44", "ML_DSA_65", "ML_DSA_87"})
    void privIsTheSeedAndItRegeneratesTheRfcPublicKey(String figure) {
        byte[] seed = hex(figure, "priv");
        assertThat(seed).hasSize(32);                                       // RFC 9964 §4: priv MUST be the 32-byte seed
        MLDSAParameters params = switch (figure) {
            case "ML_DSA_44" -> MLDSAParameters.ml_dsa_44;
            case "ML_DSA_65" -> MLDSAParameters.ml_dsa_65;
            default -> MLDSAParameters.ml_dsa_87;
        };
        byte[] pub = new MLDSAPrivateKeyParameters(params, seed).getPublicKeyParameters().getEncoded();
        assertThat(pub).isEqualTo(hex(figure, "raw_public_key"));
    }

    @ParameterizedTest
    @CsvSource({"ML_DSA_44"})
    void importRefusesWhatTheRfcForbidsOrWeCannotCheck(String figure) {
        assertThatThrownBy(() -> Jwk.fromJwk(jwk(figure)))                  // RFC 9964 §3: priv MUST NOT be in public keys
                .hasMessageContaining("private key material");
        Map<String, Object> noAlg = publicJwk(figure);
        noAlg.remove("alg");                                                // RFC 9964 §3: alg REQUIRED for AKP
        assertThatThrownBy(() -> Jwk.fromJwk(noAlg)).hasMessageContaining("alg");
        Map<String, Object> wrongAlg = publicJwk(figure);
        wrongAlg.put("alg", "ML-DSA-65");                                   // a 44 key claiming to be 65 (§7.3 validation)
        assertThatThrownBy(() -> Jwk.fromJwk(wrongAlg)).hasMessageContaining("must be 1952 bytes");
        Map<String, Object> wrongKty = publicJwk(figure);
        wrongKty.put("kty", "OKP");
        assertThatThrownBy(() -> Jwk.fromJwk(wrongKty)).hasMessageContaining("does not match");
    }
}
