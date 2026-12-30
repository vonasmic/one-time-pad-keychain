package fel.cvut.certGen;

import fel.cvut.tls.SoftwareLeaf;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jcajce.interfaces.MLDSAPublicKey;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.file.Files;
import java.nio.file.FileSystems;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag("unit")
class CertGeneratorTest {

    private static final String PASSWORD = "changeit-test";

    @BeforeAll
    static void bc() {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    @Test
    void rejectsLegacyHsmPublicKeyBeforeRelabelingItAsMlDsa65() throws Exception {
        var failure = assertThrows(java.security.GeneralSecurityException.class,
                () -> CertGenerator.decodeHsmPublicKey(new byte[1312]));
        assertTrue(failure.getMessage().contains("1952 bytes; found 1312"));
        assertTrue(failure.getMessage().contains("HSM_MLDSA_GROUP"));
        byte[] raw = ((MLDSAPublicKey) mlDsa().getPublic()).getPublicData();
        assertArrayEquals(raw, ((MLDSAPublicKey) CertGenerator.decodeHsmPublicKey(raw)).getPublicData());
    }

    @Test
    void networkStyleFailuresCountAsHsmUnreachable() {
        assertTrue(CertGenerator.isHsmConnectionFailure(new SocketTimeoutException("read")));
        assertTrue(CertGenerator.isHsmConnectionFailure(new UnknownHostException("hsm.local")));
        assertTrue(CertGenerator.isHsmConnectionFailure(new IOException("Connection timed out")));
        assertTrue(CertGenerator.isHsmConnectionFailure(
                new RuntimeException("a", new RuntimeException("b", new IOException("connection refused")))));
    }

    @Test
    void otherFailuresAreNotHsmConnectionProblems() {
        assertFalse(CertGenerator.isHsmConnectionFailure(new RuntimeException()));
        assertFalse(CertGenerator.isHsmConnectionFailure(new IllegalStateException("Required environment variable not set: PIN")));
        assertFalse(CertGenerator.isHsmConnectionFailure(new IllegalStateException((String) null)));
        assertFalse(CertGenerator.isHsmConnectionFailure(new java.security.KeyStoreException("bad keystore")));
    }

    @Test
    void signsRawMlDsaLeafWithClientCaAndWritesPem(@TempDir Path dir) throws Exception {
        KeyPair caKeys = mlDsa();
        X500Name caName = new X500Name("CN=Test-Client-CA");
        X509Certificate caCert = new JcaX509CertificateConverter().setProvider("BC").getCertificate(
                new JcaX509v3CertificateBuilder(caName, BigInteger.ONE, new Date(),
                        new Date(System.currentTimeMillis() + 86_400_000L), caName, caKeys.getPublic())
                        .build(new JcaContentSignerBuilder("ML-DSA").setProvider("BC").build(caKeys.getPrivate())));
        Path p12 = dir.resolve("client_ca.p12");
        KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
        ks.load(null, null);
        ks.setKeyEntry("ca", caKeys.getPrivate(), PASSWORD.toCharArray(), new X509Certificate[] {caCert});
        try (FileOutputStream out = new FileOutputStream(p12.toFile())) {
            ks.store(out, PASSWORD.toCharArray());
        }

        KeyPair device = mlDsa();
        byte[] rawPub = ((MLDSAPublicKey) device.getPublic()).getPublicData();
        assertEquals(1952, rawPub.length);

        X509Certificate leaf = SoftwareLeaf.signRawMlDsa65Leaf(p12, PASSWORD, rawPub, "device-7");

        assertEquals("CN=device-7", leaf.getSubjectX500Principal().getName());
        assertEquals(caCert.getSubjectX500Principal(), leaf.getIssuerX500Principal());
        assertDoesNotThrow(() -> leaf.verify(caCert.getPublicKey(), "BC"));
        assertArrayEquals(rawPub, ((MLDSAPublicKey) leaf.getPublicKey()).getPublicData());

        Path pem = dir.resolve("out").resolve("device.pem");
        SoftwareLeaf.writeCertPem(leaf, pem);
        String text = Files.readString(pem);
        assertTrue(text.startsWith("-----BEGIN CERTIFICATE-----\n"));
        assertTrue(text.endsWith("-----END CERTIFICATE-----\n"));
        try (FileInputStream in = new FileInputStream(pem.toFile())) {
            X509Certificate reread = (X509Certificate) CertificateFactory.getInstance("X.509", "BC")
                    .generateCertificate(in);
            assertEquals(leaf, reread);
        }
    }

    @Test
    void signRejectsWrongKeyLength(@TempDir Path dir) {
        assertThrows(IllegalArgumentException.class,
                () -> SoftwareLeaf.signRawMlDsa65Leaf(dir.resolve("none.p12"), PASSWORD, new byte[32], "x"));
    }

    @Test
    void createsSelfSignedMlDsa65OwnerAndLeavesDeviceDirsAlone(@TempDir Path dir) throws Throwable {
        CertGenerator.CaMaterial ca = clientCa("CN=PQC-Client-CA");
        withPkcs12Password(() -> {
            CertGenerator.provisionOwnerIdentity(dir);
            CertGenerator.OwnerBundle bundle = CertGenerator.ownerBundle(dir);
            assertTrue(Files.isRegularFile(bundle.certPath()));
            assertTrue(Files.isRegularFile(bundle.keyPath()));
            assertTrue(Files.isRegularFile(bundle.p12Path()));
            assertFalse(Files.exists(dir.resolve("client")));
            assertFalse(Files.exists(dir.resolve("client2")));

            X509Certificate leaf = readPem(bundle.certPath());
            assertEquals("CN=" + CertGenerator.OWNER_CN, leaf.getSubjectX500Principal().getName());
            assertEquals("ML-DSA-65", leaf.getPublicKey().getAlgorithm());
            assertEquals(1952, ((MLDSAPublicKey) leaf.getPublicKey()).getPublicData().length);
            assertEquals("2.16.840.1.101.3.4.3.18", leaf.getSigAlgOID());
            assertSelfSignedAndNotClientCaLeaf(leaf, ca.cert());

            byte[] certBytes = Files.readAllBytes(bundle.certPath());
            byte[] keyBytes = Files.readAllBytes(bundle.keyPath());
            CertGenerator.provisionOwnerIdentity(dir);
            assertArrayEquals(certBytes, Files.readAllBytes(bundle.certPath()));
            assertArrayEquals(keyBytes, Files.readAllBytes(bundle.keyPath()));

            KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
            try (FileInputStream in = new FileInputStream(bundle.p12Path().toFile())) {
                ks.load(in, PASSWORD.toCharArray());
            }
            assertEquals("ML-DSA-65", ks.getKey("user", PASSWORD.toCharArray()).getAlgorithm());
            assertEquals(leaf, ks.getCertificate("user"));
            assertEquals(1, ks.getCertificateChain("user").length);
        });
    }

    @Test
    void reissuesOwnerCertSignedByClientCaAsSelfSignedAndKeepsTheSameKey(@TempDir Path dir) throws Throwable {
        CertGenerator.CaMaterial ca = clientCa("CN=PQC-Client-CA");
        CertGenerator.OwnerBundle bundle = CertGenerator.ownerBundle(dir);
        KeyPair owner = mlDsa();
        X509Certificate caSigned = new JcaX509CertificateConverter().setProvider("BC").getCertificate(
                new JcaX509v3CertificateBuilder(
                        ca.cert(), BigInteger.TWO, new Date(),
                        new Date(System.currentTimeMillis() + 86_400_000L),
                        new X500Name("CN=otp-user"), owner.getPublic())
                        .build(new JcaContentSignerBuilder("ML-DSA").setProvider("BC").build(ca.keys().getPrivate())));
        Files.createDirectories(bundle.dir());
        writePem(bundle.certPath(), "CERTIFICATE", caSigned.getEncoded());
        writePem(bundle.keyPath(), "PRIVATE KEY", owner.getPrivate().getEncoded());
        byte[] originalPub = ((MLDSAPublicKey) owner.getPublic()).getPublicData();
        withPkcs12Password(() -> {
            CertGenerator.provisionOwnerIdentity(dir);
            X509Certificate reissued = readPem(bundle.certPath());
            assertArrayEquals(originalPub, ((MLDSAPublicKey) reissued.getPublicKey()).getPublicData());
            assertSelfSignedAndNotClientCaLeaf(reissued, ca.cert());
            assertDoesNotThrow(() -> reissued.verify(owner.getPublic(), "BC"));

            byte[] certBytes = Files.readAllBytes(bundle.certPath());
            CertGenerator.provisionOwnerIdentity(dir);
            assertArrayEquals(certBytes, Files.readAllBytes(bundle.certPath()));

            KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
            try (FileInputStream in = new FileInputStream(bundle.p12Path().toFile())) {
                ks.load(in, PASSWORD.toCharArray());
            }
            assertEquals(reissued, ks.getCertificate("user"));
            assertEquals(1, ks.getCertificateChain("user").length);
        });
    }

    private static void assertSelfSignedAndNotClientCaLeaf(X509Certificate leaf, X509Certificate clientCa) {
        assertEquals(leaf.getSubjectX500Principal(), leaf.getIssuerX500Principal());
        assertDoesNotThrow(() -> leaf.verify(leaf.getPublicKey(), "BC"));
        assertFalse(leaf.getIssuerX500Principal().equals(clientCa.getSubjectX500Principal()));
        assertThrows(GeneralSecurityException.class, () -> leaf.verify(clientCa.getPublicKey(), "BC"));
    }

    @Test
    void refusesMlDsa44OwnerMaterial(@TempDir Path dir) throws Exception {
        CertGenerator.CaMaterial ca = clientCa("CN=PQC-Client-CA");
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-DSA", "BC");
        kpg.initialize(MLDSAParameterSpec.ml_dsa_44, new SecureRandom());
        KeyPair legacy = kpg.generateKeyPair();
        X509Certificate leaf = new JcaX509CertificateConverter().setProvider("BC").getCertificate(
                new JcaX509v3CertificateBuilder(
                        ca.cert(), BigInteger.TWO, new Date(),
                        new Date(System.currentTimeMillis() + 86_400_000L),
                        new X500Name("CN=otp-user"), legacy.getPublic())
                        .build(new JcaContentSignerBuilder("ML-DSA").setProvider("BC").build(ca.keys().getPrivate())));
        CertGenerator.OwnerBundle bundle = CertGenerator.ownerBundle(dir);
        Files.createDirectories(bundle.dir());
        writePem(bundle.certPath(), "CERTIFICATE", leaf.getEncoded());
        writePem(bundle.keyPath(), "PRIVATE KEY", legacy.getPrivate().getEncoded());
        byte[] keyBefore = Files.readAllBytes(bundle.keyPath());

        GeneralSecurityException failure = assertThrows(GeneralSecurityException.class,
                () -> CertGenerator.provisionOwnerIdentity(dir));
        assertTrue(failure.getMessage().contains("ML-DSA-65"));
        assertTrue(failure.getMessage().contains("1312"));
        assertArrayEquals(keyBefore, Files.readAllBytes(bundle.keyPath()));
    }

    @Test
    void privateKeysAndPkcs12FilesAreOwnerOnly(@TempDir Path dir) throws Throwable {
        Assumptions.assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"));
        var ownerOnly = PosixFilePermissions.fromString("rw-------");
        var readable = PosixFilePermissions.fromString("rw-r--r--");
        withPkcs12Password(() -> {
            CertGenerator.provisionOwnerIdentity(dir);
            CertGenerator.OwnerBundle bundle = CertGenerator.ownerBundle(dir);
            assertEquals(ownerOnly, Files.getPosixFilePermissions(bundle.keyPath()));
            assertEquals(ownerOnly, Files.getPosixFilePermissions(bundle.p12Path()));

            Files.setPosixFilePermissions(bundle.p12Path(), readable);
            CertGenerator.provisionOwnerIdentity(dir);
            assertEquals(ownerOnly, Files.getPosixFilePermissions(bundle.p12Path()));
            assertEquals(ownerOnly, Files.getPosixFilePermissions(bundle.keyPath()));

            var loadOrCreateCa = CertGenerator.class.getDeclaredMethod(
                    "loadOrCreateCa", Path.class, String.class, String.class, String.class);
            loadOrCreateCa.setAccessible(true);
            loadOrCreateCa.invoke(null, dir, "test-ca", "CN=Test-CA", "Test CA");
            Path ca = dir.resolve("ca").resolve("test-ca.p12");
            assertEquals(ownerOnly, Files.getPosixFilePermissions(ca));
        });
    }

    @Test
    void refusesAPartialOwnerBundle(@TempDir Path dir) throws Exception {
        CertGenerator.OwnerBundle bundle = CertGenerator.ownerBundle(dir);
        Files.createDirectories(bundle.dir());
        Files.writeString(bundle.certPath(), "cert-only");
        IllegalStateException failure = assertThrows(IllegalStateException.class,
                () -> CertGenerator.provisionOwnerIdentity(dir));
        assertTrue(failure.getMessage().contains("Incomplete owner bundle"));
    }

    @Test
    void leavesALoneOwnerPkcs12Untouched(@TempDir Path dir) throws Exception {
        CertGenerator.OwnerBundle bundle = CertGenerator.ownerBundle(dir);
        Files.createDirectories(bundle.dir());
        Files.writeString(bundle.p12Path(), "keep");
        CertGenerator.provisionOwnerIdentity(dir);
        assertEquals("keep", Files.readString(bundle.p12Path()));
        assertFalse(Files.exists(bundle.certPath()));
        assertFalse(Files.exists(bundle.keyPath()));
    }

    private static void withPkcs12Password(Executable body) throws Throwable {
        char[] previous = CertGenerator.pkcs12Password;
        CertGenerator.pkcs12Password = PASSWORD.toCharArray();
        try {
            body.execute();
        } finally {
            Arrays.fill(CertGenerator.pkcs12Password, '\0');
            CertGenerator.pkcs12Password = previous;
        }
    }

    private static CertGenerator.CaMaterial clientCa(String dn) throws Exception {
        KeyPair keys = mlDsa();
        X500Name name = new X500Name(dn);
        X509Certificate cert = new JcaX509CertificateConverter().setProvider("BC").getCertificate(
                new JcaX509v3CertificateBuilder(name, BigInteger.ONE, new Date(),
                        new Date(System.currentTimeMillis() + 86_400_000L), name, keys.getPublic())
                        .build(new JcaContentSignerBuilder("ML-DSA").setProvider("BC").build(keys.getPrivate())));
        return new CertGenerator.CaMaterial(keys, cert);
    }

    private static X509Certificate readPem(Path pem) throws Exception {
        try (FileInputStream in = new FileInputStream(pem.toFile())) {
            return (X509Certificate) CertificateFactory.getInstance("X.509", "BC").generateCertificate(in);
        }
    }

    private static void writePem(Path path, String label, byte[] der) throws IOException {
        String body = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(der);
        Files.writeString(path, "-----BEGIN " + label + "-----\n" + body + "\n-----END " + label + "-----\n",
                StandardCharsets.US_ASCII);
    }

    private static KeyPair mlDsa() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-DSA", "BC");
        kpg.initialize(MLDSAParameterSpec.ml_dsa_65, new SecureRandom());
        return kpg.generateKeyPair();
    }
}