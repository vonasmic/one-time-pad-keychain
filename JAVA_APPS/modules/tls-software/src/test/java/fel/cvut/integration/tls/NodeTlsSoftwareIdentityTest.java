package fel.cvut.integration.tls;

import fel.cvut.tls.*;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.Tag;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import java.io.IOException;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

@Tag("integration")
class NodeTlsSoftwareIdentityTest {

    private static final char[] PASSWORD = "password".toCharArray();

    @BeforeAll
    static void installSoftware() {
        SoftwareTls.installSoftware();
    }

    @Test
    void pkcs12AndPemLeavesMatch(@TempDir Path tmp) throws Exception {
        Fixture fx = Fixture.write(tmp);
        X509Certificate fromPem = SoftwareTls.softwareLeafFromPem(fx.certPem);
        X509Certificate fromP12 = SoftwareTls.softwareLeafFromPkcs12(fx.p12, PASSWORD);
        assertArrayEquals(fromPem.getEncoded(), fromP12.getEncoded());
        assertArrayEquals(fx.leaf.getEncoded(), fromPem.getEncoded());
    }

    @Test
    void pemAndPkcs12ContextsHandshake(@TempDir Path tmp) throws Exception {
        Fixture fx = Fixture.write(tmp);
        SSLContext pem = SoftwareTls.createContextFromPem(fx.certPem, fx.keyPem, fx.caPem);
        SSLContext p12 = SoftwareTls.createContextFromPkcs12(fx.p12, PASSWORD, fx.caPem);
        handshake(p12, pem);
        handshake(pem, p12);
    }

    @Test
    void missingPkcs12FailsClosed(@TempDir Path tmp) {
        Path missing = tmp.resolve("absent.p12");
        assertThrows(IllegalStateException.class,
                () -> SoftwareTls.createContextFromPkcs12(missing, PASSWORD, tmp.resolve("ca.pem")));
        assertThrows(IllegalStateException.class,
                () -> SoftwareTls.softwareLeafFromPkcs12(missing, PASSWORD));
    }

    @Test
    void rejectsLegacyPublicKeyRelabeledWithMlDsa65Oid(@TempDir Path tmp) throws Exception {
        Fixture fx = Fixture.write(tmp);
        KeyPair keys = mlDsa(MLDSAParameterSpec.ml_dsa_65);
        var factory = java.security.KeyFactory.getInstance("ML-DSA", "BC");
        var badPublic = factory.generatePublic(new org.bouncycastle.jcajce.spec.MLDSAPublicKeySpec(
                MLDSAParameterSpec.ml_dsa_65, new byte[1312]));
        X509Certificate malformedCa = selfSignedCa(new KeyPair(badPublic, keys.getPrivate()), "CN=bad-ca");
        writePem(fx.caPem, malformedCa);
        var failure = assertThrows(IllegalArgumentException.class,
                () -> SoftwareTls.createContextFromPkcs12(fx.p12, PASSWORD, fx.caPem));
        org.junit.jupiter.api.Assertions.assertTrue(failure.getMessage().contains("raw public key bytes=1312"));
    }

    @Test
    void rejectsMlDsa44IdentityBeforeHandshake(@TempDir Path tmp) throws Exception {
        Fixture fx = Fixture.write(tmp, MLDSAParameterSpec.ml_dsa_44, MLDSAParameterSpec.ml_dsa_44);
        var pem = assertThrows(IllegalArgumentException.class,
                () -> SoftwareTls.createContextFromPem(fx.certPem, fx.keyPem, fx.caPem));
        var p12 = assertThrows(IllegalArgumentException.class,
                () -> SoftwareTls.createContextFromPkcs12(fx.p12, PASSWORD, fx.caPem));
        org.junit.jupiter.api.Assertions.assertTrue(pem.getMessage().contains("ML-DSA-65"));
        org.junit.jupiter.api.Assertions.assertTrue(p12.getMessage().contains("ML-DSA-44"));
    }

    @Test
    void rejectsMlDsa65LeafSignedByMlDsa44Ca(@TempDir Path tmp) throws Exception {
        Fixture fx = Fixture.write(tmp, MLDSAParameterSpec.ml_dsa_44, MLDSAParameterSpec.ml_dsa_65);
        var failure = assertThrows(IllegalArgumentException.class,
                () -> SoftwareTls.createContextFromPkcs12(fx.p12, PASSWORD, fx.caPem));
        org.junit.jupiter.api.Assertions.assertTrue(failure.getMessage().contains("signature=ML-DSA-44"));
    }

    @Test
    void reproducesOriginalAlertWithUnvalidatedMlDsa44Server(@TempDir Path tmp) throws Exception {
        Fixture old = Fixture.write(Files.createDirectory(tmp.resolve("old")),
                MLDSAParameterSpec.ml_dsa_44, MLDSAParameterSpec.ml_dsa_44);
        Fixture current = Fixture.write(Files.createDirectory(tmp.resolve("current")));
        SSLContext oldContext = unvalidatedContext(old);
        SSLContext currentContext = unvalidatedContext(current);
        try (SSLServerSocket server = SoftwareTls.createServerSocket(0, oldContext,
                SoftwareTls.TlsProfile.PURE_PQC, false, InetAddress.getLoopbackAddress())) {
            AtomicReference<Throwable> serverFailure = new AtomicReference<>();
            Thread acceptor = Thread.ofVirtual().start(() -> {
                try (SSLSocket accepted = (SSLSocket) server.accept()) {
                    accepted.setSoTimeout(5000);
                    accepted.startHandshake();
                } catch (Throwable failure) {
                    serverFailure.set(failure);
                }
            });
            try (SSLSocket client = (SSLSocket) currentContext.getSocketFactory()
                    .createSocket("127.0.0.1", server.getLocalPort())) {
                client.setSSLParameters(SoftwareTls.parameters(SoftwareTls.TlsProfile.PURE_PQC));
                client.setEnabledCipherSuites(new String[]{"TLS_AES_256_GCM_SHA384"});
                client.setSoTimeout(5000);
                assertThrows(IOException.class, client::startHandshake);
            }
            acceptor.join(6000);
            org.junit.jupiter.api.Assertions.assertNotNull(serverFailure.get());
            org.junit.jupiter.api.Assertions.assertTrue(serverFailure.get().getMessage()
                    .contains("found no selectable cipher suite among the 1 offered"), serverFailure.get().toString());
        }
    }

    /** Reproduce the old loader without bypassing production validation. Test fixtures only. */
    private static SSLContext unvalidatedContext(Fixture fx) throws Exception {
        KeyStore identity = TlsStores.loadPkcs12(fx.p12, PASSWORD);
        var kmf = javax.net.ssl.KeyManagerFactory.getInstance("PKIX", "BCJSSE");
        kmf.init(identity, PASSWORD);
        var tmf = javax.net.ssl.TrustManagerFactory.getInstance("PKIX", "BCJSSE");
        tmf.init(TlsStores.trustStoreFromCert(TlsStores.readPemCerts(fx.caPem).get(0), fx.caPem));
        SSLContext ctx = SSLContext.getInstance("TLSv1.3", "BCJSSE");
        ctx.init(kmf.getKeyManagers(), tmf.getTrustManagers(), new java.security.SecureRandom());
        return ctx;
    }

    private static void handshake(SSLContext serverCtx, SSLContext clientCtx) throws Exception {
        try (SSLServerSocket server = SoftwareTls.createServerSocket(
                0, serverCtx, SoftwareTls.TlsProfile.PURE_PQC, true, InetAddress.getLoopbackAddress())) {
            int port = server.getLocalPort();
            AtomicReference<Throwable> serverError = new AtomicReference<>();
            Thread acceptor = Thread.ofVirtual().unstarted(() -> {
                try (SSLSocket accepted = (SSLSocket) server.accept()) {
                    accepted.startHandshake();
                    assertEquals("TLSv1.3", accepted.getSession().getProtocol());
                } catch (Throwable t) {
                    serverError.set(t);
                }
            });
            acceptor.start();
            try (SSLSocket client = SoftwareTls.createClientSocket(
                    "127.0.0.1", port, clientCtx, SoftwareTls.TlsProfile.PURE_PQC)) {
                assertEquals("TLSv1.3", client.getSession().getProtocol());
            }
            acceptor.join();
            Throwable err = serverError.get();
            if (err instanceof Exception e) {
                throw e;
            }
            if (err instanceof Error e) {
                throw e;
            }
            if (err != null) {
                throw new IOException(err);
            }
        }
    }

    private record Fixture(Path certPem, Path keyPem, Path caPem, Path p12, X509Certificate leaf) {
        static Fixture write(Path dir) throws Exception {
            return write(dir, MLDSAParameterSpec.ml_dsa_65, MLDSAParameterSpec.ml_dsa_65);
        }

        static Fixture write(Path dir, MLDSAParameterSpec caParam, MLDSAParameterSpec leafParam) throws Exception {
            KeyPair caKeys = mlDsa(caParam);
            X509Certificate ca = selfSignedCa(caKeys, "CN=software-test-ca");
            KeyPair leafKeys = mlDsa(leafParam);
            X509Certificate leaf = issueLeaf(ca, caKeys.getPrivate(), leafKeys, "CN=otp-user");

            Path certPem = dir.resolve("user-cert.pem");
            Path keyPem = dir.resolve("user-key.pem");
            Path caPem = dir.resolve("client_ca.pem");
            Path p12 = dir.resolve("user.p12");
            writePem(certPem, leaf);
            writePem(keyPem, leafKeys.getPrivate());
            writePem(caPem, ca);
            writePkcs12(p12, leafKeys.getPrivate(), leaf, ca);
            return new Fixture(certPem, keyPem, caPem, p12, leaf);
        }
    }

    private static KeyPair mlDsa(MLDSAParameterSpec parameter) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-DSA", BouncyCastleProvider.PROVIDER_NAME);
        kpg.initialize(parameter);
        return kpg.generateKeyPair();
    }

    private static X509Certificate selfSignedCa(KeyPair keys, String dn) throws Exception {
        Date now = new Date();
        X500Name name = new X500Name(dn);
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                name, BigInteger.ONE, now, new Date(now.getTime() + 86_400_000L), name, keys.getPublic());
        ContentSigner signer = new JcaContentSignerBuilder(keys.getPrivate().getAlgorithm())
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .build(keys.getPrivate());
        return new JcaX509CertificateConverter()
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .getCertificate(builder.build(signer));
    }

    private static X509Certificate issueLeaf(
            X509Certificate ca, PrivateKey caKey, KeyPair leafKeys, String dn
    ) throws Exception {
        Date now = new Date();
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                ca, BigInteger.valueOf(2), now, new Date(now.getTime() + 86_400_000L),
                new X500Name(dn), leafKeys.getPublic());
        ContentSigner signer = new JcaContentSignerBuilder(caKey.getAlgorithm())
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .build(caKey);
        return new JcaX509CertificateConverter()
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .getCertificate(builder.build(signer));
    }

    private static void writePem(Path path, Object pemObject) throws IOException {
        try (var writer = new JcaPEMWriter(Files.newBufferedWriter(path))) {
            writer.writeObject(pemObject);
        }
    }

    private static void writePkcs12(Path p12, PrivateKey key, X509Certificate leaf, X509Certificate ca)
            throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12", BouncyCastleProvider.PROVIDER_NAME);
        ks.load(null, null);
        ks.setKeyEntry("user", key, PASSWORD, new Certificate[]{leaf, ca});
        try (OutputStream out = Files.newOutputStream(p12)) {
            ks.store(out, PASSWORD);
        }
    }
}
