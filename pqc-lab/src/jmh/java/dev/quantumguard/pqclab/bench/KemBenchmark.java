package dev.quantumguard.pqclab.bench;

import dev.quantumguard.pqclab.kem.HybridKem;
import dev.quantumguard.pqclab.kem.HybridKem.Envelope;
import dev.quantumguard.pqclab.kem.HybridKem.RecipientKeys;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.concurrent.TimeUnit;
import javax.crypto.Cipher;
import javax.crypto.KEM;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;

/**
 * Key transport, today vs post-quantum: RSA-3072 OAEP wrap of an AES-256 data key (what
 * samples/crypto-commons-java does) against ML-KEM-768 alone and the X25519 + ML-KEM-768 hybrid envelope.
 */
@State(Scope.Benchmark)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
public class KemBenchmark {
    static final byte[] DATA = new byte[256];
    static final byte[] AAD = "bench".getBytes();

    KeyPair rsa;
    SecretKey dataKey;
    byte[] wrapped;
    KeyPair mlKem;
    KEM.Encapsulated mlKemEnc;
    RecipientKeys hybrid;
    Envelope envelope;

    @Setup
    public void setup() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(3072);
        rsa = g.generateKeyPair();
        KeyGenerator aes = KeyGenerator.getInstance("AES");
        aes.init(256);
        dataKey = aes.generateKey();
        wrapped = rsaWrap();
        mlKem = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
        mlKemEnc = KEM.getInstance("ML-KEM").newEncapsulator(mlKem.getPublic()).encapsulate();
        hybrid = RecipientKeys.generate();
        envelope = hybridSeal();
    }

    @Benchmark
    public byte[] rsaWrap() throws Exception {
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        c.init(Cipher.WRAP_MODE, rsa.getPublic());
        return c.wrap(dataKey);
    }

    @Benchmark
    public Object rsaUnwrap() throws Exception {
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        c.init(Cipher.UNWRAP_MODE, rsa.getPrivate());
        return c.unwrap(wrapped, "AES", Cipher.SECRET_KEY);
    }

    @Benchmark
    public Object mlKemEncapsulate() throws Exception {
        return KEM.getInstance("ML-KEM").newEncapsulator(mlKem.getPublic()).encapsulate();
    }

    @Benchmark
    public Object mlKemDecapsulate() throws Exception {
        return KEM.getInstance("ML-KEM").newDecapsulator(mlKem.getPrivate()).decapsulate(mlKemEnc.encapsulation());
    }

    @Benchmark
    public Object mlKemKeygen() {
        try {
            return KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @Benchmark
    public Envelope hybridSeal() throws Exception {
        return HybridKem.seal(hybrid.x25519().getPublic(), hybrid.mlKem().getPublic(), DATA, AAD);
    }

    @Benchmark
    public byte[] hybridOpen() throws Exception {
        return HybridKem.open(hybrid, envelope, AAD);
    }
}
