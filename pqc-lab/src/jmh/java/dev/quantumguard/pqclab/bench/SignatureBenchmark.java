package dev.quantumguard.pqclab.bench;

import dev.quantumguard.pqclab.jose.JwsAlgorithm;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.Signature;
import java.util.concurrent.TimeUnit;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Level;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Param;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;

/**
 * Average time per operation, single thread, on the same JWS signing input the service signs. Sign/verify use
 * a fresh JCA Signature per operation, as the service does. Keygen is benchmarked separately because RSA keygen
 * is orders of magnitude slower and is not on the request path.
 */
@State(Scope.Benchmark)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
public class SignatureBenchmark {
    @Param({"RS256", "PS256", "ES256", "EDDSA", "ML_DSA_44", "ML_DSA_65", "ML_DSA_87"})
    public JwsAlgorithm alg;

    private KeyPair keys;
    private byte[] input;
    private byte[] signature;

    @Setup(Level.Trial)
    public void setup() throws Exception {
        keys = alg.generateKeyPair();
        // a realistic JWT signing input: base64url(header) "." base64url(~300 bytes of claims)
        input = ("eyJhbGciOiJNTC1EU0EtNjUiLCJraWQiOiJrMSIsInR5cCI6IkpXVCJ9." + "e".repeat(400))
                .getBytes(StandardCharsets.US_ASCII);
        signature = sign();
    }

    @Benchmark
    public byte[] sign() throws Exception {
        Signature s = alg.newSignature();
        s.initSign(keys.getPrivate());
        s.update(input);
        return s.sign();
    }

    @Benchmark
    public boolean verify() throws Exception {
        Signature s = alg.newSignature();
        s.initVerify(keys.getPublic());
        s.update(input);
        return s.verify(signature);
    }

    @Benchmark
    public KeyPair keygen() {
        return alg.generateKeyPair();
    }
}
