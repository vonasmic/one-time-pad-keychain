package fel.cvut.userapp;

import fel.cvut.se.EnvSecrets;
import fel.cvut.se.SeBytes;
import fel.cvut.se.SeManage;
import fel.cvut.tls.SoftwareLeaf;
import fel.cvut.tls.SoftwareTls;
import fel.cvut.tls.TlsStores;
import fel.cvut.usb.SeUsbLink;

import javax.net.ssl.SSLContext;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Non-interactive USB session for one token: owner TLS, INIT LAB, peer add, and OTP
 * encrypt/decrypt. Same chip methods as UserApp / {@code se-bench}, without the REPL.
 */
public final class ChipSession implements AutoCloseable {

    private static final Pattern FIRST_INT = Pattern.compile("(\\d+)");

    private final String port;
    private final int baud;
    private final Path deviceCert;
    private SeUsbLink link;
    private SSLContext ownerCtx;
    private X509Certificate ownerCert;

    public ChipSession(String port, Path deviceCert) {
        this(port, SeUsbLink.DEFAULT_BAUD, deviceCert);
    }

    public ChipSession(String port, int baud, Path deviceCert) {
        this.port = Objects.requireNonNull(port, "port");
        this.baud = baud;
        this.deviceCert = Objects.requireNonNull(deviceCert, "deviceCert");
    }

    public String port() {
        return port;
    }

    public boolean isOpen() {
        return link != null && link.isOpen();
    }

    public Path deviceCert() {
        return deviceCert;
    }

    /** Current link; reopened lazily after {@link #closeLink()} or when the device went away. */
    public SeUsbLink usb() throws Exception {
        if (link != null && !link.isOpen()) {
            closeLink();
        }
        if (link == null) {
            link = SeUsbLink.open(port, baud);
        }
        return link;
    }

    public void closeLink() {
        if (link != null) {
            link.close();
            link = null;
        }
    }

    @Override
    public void close() {
        closeLink();
    }

    public SSLContext ownerCtx() throws Exception {
        if (ownerCtx == null) {
            ownerCtx = newOwnerCtx();
        }
        return ownerCtx;
    }

    public X509Certificate ownerCert() throws Exception {
        if (ownerCert == null) {
            ownerCert = loadOwnerCert();
        }
        return ownerCert;
    }

    public byte[] ownerSpki() throws Exception {
        return PeerCertHash.rawSpkiBits(ownerCert());
    }

    /** Owner SSLContext built exactly like UserApplication.main (p12 if present, else PEM). */
    public static SSLContext newOwnerCtx() throws Exception {
        Path certs = SoftwareTls.certsDir();
        Path p12 = certPath(certs, "USERAPP_OWNER_P12", "user/user.p12");
        if (Files.isRegularFile(p12)) {
            char[] pw = EnvSecrets.envOrScan("USERAPP_OWNER_P12_PASSWORD").toCharArray();
            try {
                return SoftwareTls.createContextFromPkcs12(p12, pw, SoftwareTls.clientCaPem());
            } finally {
                Arrays.fill(pw, '\0');
            }
        }
        return SoftwareTls.createContextFromPem(
                certPath(certs, "USERAPP_OWNER_CERT", "user/user-cert.pem"),
                certPath(certs, "USERAPP_OWNER_KEY", "user/user-key.pem"),
                SoftwareTls.clientCaPem());
    }

    public static X509Certificate loadOwnerCert() throws Exception {
        Path certs = SoftwareTls.certsDir();
        Path p12 = certPath(certs, "USERAPP_OWNER_P12", "user/user.p12");
        if (Files.isRegularFile(p12)) {
            char[] pw = EnvSecrets.envOrScan("USERAPP_OWNER_P12_PASSWORD").toCharArray();
            try {
                return SoftwareTls.softwareLeafFromPkcs12(p12, pw);
            } finally {
                Arrays.fill(pw, '\0');
            }
        }
        return SoftwareTls.softwareLeafFromPem(certPath(certs, "USERAPP_OWNER_CERT", "user/user-cert.pem"));
    }

    public boolean kemProvisioned() throws Exception {
        return new OwnerAuth(usb(), ownerCtx()).tropicKemPub().isPresent();
    }

    /**
     * INIT LAB without console prompts: {@link ChipInit#enroll} with {@link ChipInit.Profile#LAB}.
     * The chip must not already have ML-KEM provisioned; call {@link #ownerReplace} first to reset.
     */
    public void enrollLab(String pin, String ownerPassword) throws Exception {
        Objects.requireNonNull(pin, "pin");
        Objects.requireNonNull(ownerPassword, "ownerPassword");
        SSLContext ctx = ownerCtx();
        Path certs = SoftwareTls.certsDir();
        Path saeCa = certPath(certs, "USERAPP_SAE_CA", "ca/root-ca.pem");
        Path clientCaP12 = certPath(certs, "USERAPP_CLIENT_CA_P12", "ca/client_ca.p12");
        String clientCaPw = EnvSecrets.envOrScan("USERAPP_CLIENT_CA_P12_PASSWORD");
        byte[] ownerSpki = ownerSpki();
        byte[] saeCaDer = TlsStores.readPemCerts(saeCa).get(0).getEncoded();
        byte[] ownerPwBytes = ownerPassword.getBytes(StandardCharsets.US_ASCII);
        OwnerAuth chip = new OwnerAuth(usb(), ctx);
        ChipInit.EnrollResult r = ChipInit.enroll(chip, ChipInit.FILE_CERTS,
                ChipInit.Profile.LAB, new ChipInit.EnrollRequest(
                        ownerPwBytes, pin, Optional.empty(),
                        deviceCert, clientCaP12, clientCaPw, deviceCn(deviceCert), ownerSpki, saeCaDer));
        if (!r.ok()) {
            throw new IOException("INIT LAB stopped at " + r.stoppedAt() + ": " + r.message());
        }
    }

    public SeManage.Reply ownerReplace(String oldPassword, String newPassword) throws Exception {
        ChipService chip = new ChipService(usb(), ownerCtx());
        return chip.ownerReplace(
                oldPassword.getBytes(StandardCharsets.US_ASCII),
                newPassword.getBytes(StandardCharsets.US_ASCII),
                ownerSpki());
    }

    public String clientHash() throws Exception {
        String raw = new ChipService(usb(), ownerCtx()).clientHashHex();
        if (raw == null) {
            throw new IOException("CLIENT HASH gave no reply");
        }
        String hex = raw.strip().toLowerCase();
        Matcher m = Pattern.compile("[0-9a-f]{96}").matcher(hex);
        if (!m.find()) {
            throw new IOException("CLIENT HASH gave no 96-hex hash (" + raw.strip() + ")");
        }
        return m.group();
    }

    public int tropicPadLen() throws Exception {
        String text = new ChipService(usb(), ownerCtx()).tropicPadLen();
        Matcher m = FIRST_INT.matcher(text == null ? "" : text);
        if (!m.find() || Integer.parseInt(m.group(1)) <= 0) {
            throw new IOException("TROPIC PAD LEN gave no pad size (" + text + ")");
        }
        return Integer.parseInt(m.group(1));
    }

    public String otpStatus() throws Exception {
        return new ChipService(usb(), ownerCtx()).otpStatus();
    }

    public void peerAdd(String nickname, String peerHashHex, int padPlain) throws Exception {
        ChipService chip = new ChipService(usb(), ownerCtx());
        byte[] hash = SeBytes.fromHex(PeerCertHash.parseHashHex(peerHashHex));
        SeManage.Reply reply = chip.peerAdd(nickname, hash, padPlain);
        if (!reply.ok() && reply.status() == SeManage.PEER_EXISTS) {
            chip.peerRemove(nickname);
            reply = chip.peerAdd(nickname, hash, padPlain);
        }
        if (!reply.ok()) {
            throw new IOException("PEER ADD failed: " + reply.describe());
        }
    }

    public byte[] encrypt(String pin, String message) throws Exception {
        byte[] reply = new ChipService(usb(), ownerCtx()).encrypt(pin, message);
        if (reply == null || reply.length == 0) {
            throw new IOException("empty encrypt reply");
        }
        return reply;
    }

    public byte[] decrypt(String pin, byte[] encryptReply) throws Exception {
        return new ChipService(usb(), ownerCtx()).decrypt(pin, encryptReply);
    }

    public static String deviceCn(Path deviceCert) {
        Path parent = deviceCert.getParent();
        if (parent != null && "client2".equals(parent.getFileName().toString())) {
            return SoftwareLeaf.DEVICE_CLIENT_CN_2;
        }
        return SoftwareLeaf.DEVICE_CLIENT_CN;
    }

    static Path certPath(Path certsDir, String env, String defaultRel) {
        String spec = envOrDefault(env, defaultRel);
        Path path = Path.of(spec);
        return path.isAbsolute() ? path.normalize() : certsDir.resolve(spec).normalize();
    }

    private static String envOrDefault(String name, String defaultValue) {
        String v = System.getenv(name);
        return (v == null || v.isBlank()) ? defaultValue : v.trim();
    }
}
