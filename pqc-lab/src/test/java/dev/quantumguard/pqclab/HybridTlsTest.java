package dev.quantumguard.pqclab;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Real TLS 1.3 handshakes over loopback with the JDK's own provider. Which key-exchange group was chosen is not
 * exposed by the public API, so each test pins the groups each side offers: when a handshake succeeds with only
 * one group in common, that group was used.
 */
class HybridTlsTest {
    static final String HYBRID = "X25519MLKEM768";
    static SSLContext ctx;

    @BeforeAll
    static void tls() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(256);
        KeyPair kp = g.generateKeyPair();
        X509Certificate cert = new JcaX509CertificateConverter().getCertificate(new JcaX509v3CertificateBuilder(
                new X500Name("CN=localhost"), BigInteger.ONE, Date.from(Instant.now().minus(1, ChronoUnit.DAYS)),
                Date.from(Instant.now().plus(1, ChronoUnit.DAYS)), new X500Name("CN=localhost"), kp.getPublic())
                .build(new JcaContentSignerBuilder("SHA256withECDSA").build(kp.getPrivate())));
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry("server", kp.getPrivate(), "pw".toCharArray(), new X509Certificate[] {cert});
        KeyManagerFactory kmf = KeyManagerFactory.getInstance("PKIX");
        kmf.init(ks, "pw".toCharArray());
        KeyStore ts = KeyStore.getInstance("PKCS12");
        ts.load(null, null);
        ts.setCertificateEntry("server", cert);
        TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX");
        tmf.init(ts);
        ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
    }

    /** true when a TLS 1.3 handshake succeeds with these groups offered by server and client (null = JDK default). */
    static boolean handshake(String[] serverGroups, String[] clientGroups) throws Exception {
        try (SSLServerSocket server = (SSLServerSocket) ctx.getServerSocketFactory().createServerSocket(0)) {
            SSLParameters sp = server.getSSLParameters();
            if (serverGroups != null) {
                sp.setNamedGroups(serverGroups);
            }
            server.setSSLParameters(sp);
            CompletableFuture<Void> srv = CompletableFuture.runAsync(() -> {
                try (SSLSocket s = (SSLSocket) server.accept(); InputStream in = s.getInputStream();
                     OutputStream out = s.getOutputStream()) {
                    out.write(in.read());
                } catch (Exception ignored) {
                    // client sees the failure
                }
            });
            try (SSLSocket c = (SSLSocket) ctx.getSocketFactory().createSocket("localhost", server.getLocalPort())) {
                SSLParameters cp = c.getSSLParameters();
                if (clientGroups != null) {
                    cp.setNamedGroups(clientGroups);
                }
                c.setSSLParameters(cp);
                c.startHandshake();
                c.getOutputStream().write(42);
                boolean ok = c.getInputStream().read() == 42 && "TLSv1.3".equals(c.getSession().getProtocol());
                srv.get(5, TimeUnit.SECONDS);
                return ok;
            } catch (javax.net.ssl.SSLException e) {
                return false;
            }
        }
    }

    @Test
    void jdkOffersHybridPostQuantumKeyExchangeFirstByDefault() throws Exception {
        String[] groups = SSLContext.getDefault().getDefaultSSLParameters().getNamedGroups();
        System.out.println("[tls] " + Runtime.version() + " default named groups: " + String.join(",", groups));
        assertThat(groups[0]).isEqualTo(HYBRID);
    }

    @Test
    void hybridOnlyServerAcceptsADefaultJdk25Client() throws Exception {
        assertThat(handshake(new String[] {HYBRID}, null)).isTrue();
    }

    @Test
    void hybridOnlyServerLocksOutClientsWithoutMlKem() throws Exception {
        // a client that offers only classical groups, like JDK 17 / older OpenSSL
        assertThat(handshake(new String[] {HYBRID}, new String[] {"x25519", "secp256r1"})).isFalse();
    }

    @Test
    void defaultServerSilentlyFallsBackToClassicalForOldClients() throws Exception {
        // server default offers hybrid AND classical: an old client connects fine, over classical x25519 only.
        // No error, no warning: the connection is still harvest-now-decrypt-later exposed.
        assertThat(handshake(null, new String[] {"x25519"})).isTrue();
    }
}
