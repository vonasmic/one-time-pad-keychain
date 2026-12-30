package fel.cvut.userapp;

import fel.cvut.terminal.AppLogging;
import fel.cvut.se.EnvSecrets;
import fel.cvut.se.SeBytes;
import fel.cvut.se.SeManage;
import fel.cvut.se.SecureOtp;
import fel.cvut.tls.SoftwareLeaf;
import fel.cvut.tls.SoftwareTls;
import fel.cvut.usb.SeUsbLink;

import javax.net.ssl.SSLContext;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.util.Locale;
import java.util.Scanner;

/**
 * USB console: raw chip commands, OTP encrypt/decrypt, peer hash/add, and chip INIT LAB/PROD.
 * TLS identity is the software ML-DSA PKCS#12 (or PEM fallback) in {@code certs/user/} (no HSM).
 *
 * <p>USB path is {@code USB_SERIAL_PORT} ({@code auto} scans for the keychain CDC device).
 */
public final class UserApplication {

    public static void main(String[] args) throws Exception {
        AppLogging.bindTerminal();
        AppLogging.install();
        String serialPort = envOrDefault("USB_SERIAL_PORT", SeUsbLink.DEFAULT_PORT);
        int baudRate = Integer.parseInt(envOrDefault("USB_BAUD_RATE", Integer.toString(SeUsbLink.DEFAULT_BAUD)));

        Path certs = SoftwareTls.certsDir();
        Path ownerCertPath = certPath(certs, "USERAPP_OWNER_CERT", "user/user-cert.pem");
        Path ownerKeyPath = certPath(certs, "USERAPP_OWNER_KEY", "user/user-key.pem");
        Path ownerP12Path = certPath(certs, "USERAPP_OWNER_P12", "user/user.p12");
        Path deviceCertPath = certPath(certs, "USERAPP_DEVICE_CERT", "client/client-cert.pem");
        Path saeCaPath = certPath(certs, "USERAPP_SAE_CA", "ca/root-ca.pem");
        Path clientCaP12Path = certPath(certs, "USERAPP_CLIENT_CA_P12", "ca/client_ca.p12");

        byte[] lastEncryptReply = null;

        try (Scanner sc = new Scanner(System.in);
             UsbSession usb = new UsbSession(serialPort, baudRate)) {
            char[] ownerP12Password = EnvSecrets.envOrScan("USERAPP_OWNER_P12_PASSWORD").toCharArray();
            String clientCaP12Password = EnvSecrets.envOrScan("USERAPP_CLIENT_CA_P12_PASSWORD");

            SSLContext ctx;
            X509Certificate ownerCert;
            try {
                if (Files.isRegularFile(ownerP12Path)) {
                    ctx = SoftwareTls.createContextFromPkcs12(
                            ownerP12Path, ownerP12Password, SoftwareTls.clientCaPem());
                    ownerCert = SoftwareTls.softwareLeafFromPkcs12(ownerP12Path, ownerP12Password);
                } else {
                    ctx = SoftwareTls.createContextFromPem(
                            ownerCertPath, ownerKeyPath, SoftwareTls.clientCaPem());
                    ownerCert = SoftwareTls.softwareLeafFromPem(ownerCertPath);
                }
            } finally {
                java.util.Arrays.fill(ownerP12Password, '\0');
            }
            byte[] ownerSpki = PeerCertHash.rawSpkiBits(ownerCert);
            String deviceCn = deviceCnFor(deviceCertPath);

            usb.require();
            while (true) {
                printCommandMenu();
                if (!sc.hasNextLine()) {
                    return;
                }
                String stripped = sc.nextLine().strip();
                if (stripped.isEmpty()) {
                    continue;
                }
                if (isQuit(stripped)) {
                    return;
                }

                try {
                    byte[] encryptReply = dispatch(
                            sc, usb, ctx, stripped, lastEncryptReply,
                            deviceCertPath, saeCaPath, clientCaP12Path, clientCaP12Password,
                            deviceCn, ownerSpki);
                    if (encryptReply != null) {
                        lastEncryptReply = encryptReply;
                    }
                } catch (Exception e) {
                    ConsoleStyle.errResult(commandLabel(stripped), e.getMessage());
                }
            }
        }
    }

    /**
     * @return encrypt reply bytes when ENCRYPT succeeds; otherwise {@code null}
     *         (caller keeps the previous {@code lastEncryptReply})
     */
    private static byte[] dispatch(
            Scanner sc,
            UsbSession usb,
            SSLContext ctx,
            String stripped,
            byte[] lastEncryptReply,
            Path deviceCertPath,
            Path saeCaPath,
            Path clientCaP12Path,
            String clientCaP12Password,
            String deviceCn,
            byte[] ownerSpki
    ) throws Exception {
        ChipService chip = new ChipService(usb.require(), ctx);
        String raw = stripped.toUpperCase(Locale.ROOT);

        if (raw.equals("ENCRYPT") || raw.equals("E")) {
            return runEncryptFlow(sc, chip);
        }
        if (raw.equals("DECRYPT") || raw.equals("D")) {
            runDecryptFlow(sc, chip, lastEncryptReply);
            return null;
        }
        if (raw.equals("STATUS") || raw.equals("OTP STATUS") || raw.equals("OTPSTATUS")) {
            ConsoleStyle.reply("STATUS", chip.otpStatus());
            return null;
        }
        if (ChipInit.isCsrExport(raw)) {
            try {
                ChipInit.exportClientCsr(new OwnerAuth(usb.require(), ctx), ChipInit.FILE_CERTS, deviceCertPath);
                ConsoleStyle.okResult("CSR EXPORT", "ok");
            } catch (IOException e) {
                ConsoleStyle.errResult("CSR EXPORT", e.getMessage());
            }
            return null;
        }
        if (isInsertSignedCsr(raw)) {
            runInsertSignedCsr(chip, deviceCertPath);
            return null;
        }
        if (isPairingExport(raw)) {
            runPairingExport(sc, new OwnerAuth(usb.require(), ctx), deviceCertPath);
            return null;
        }
        if (isPairingLoad(raw)) {
            runPairingLoad(sc, new OwnerAuth(usb.require(), ctx), deviceCertPath);
            return null;
        }
        if (ChipInit.isInitLab(raw)) {
            ChipInit.run(sc, usb.require(), ConsoleIo::readPin, ctx,
                    deviceCertPath, saeCaPath, clientCaP12Path, clientCaP12Password,
                    deviceCn, ownerSpki, ChipInit.Profile.LAB);
            return null;
        }
        if (ChipInit.isInitProd(raw)) {
            ChipInit.run(sc, usb.require(), ConsoleIo::readPin, ctx,
                    deviceCertPath, saeCaPath, clientCaP12Path, clientCaP12Password,
                    deviceCn, ownerSpki, ChipInit.Profile.PROD);
            return null;
        }
        if (raw.equals("INIT")) {
            ConsoleStyle.errResult("INIT", "Use INIT LAB or INIT PROD.");
            ConsoleStyle.note("INIT LAB signs the on-chip CSR with the local client CA and never pairs.");
            ConsoleStyle.warn("INIT PROD does not sign locally and may burn factory SH0 — confirm before using it.");
            return null;
        }
        if (raw.equals("OWNER")) {
            runOwnerSet(sc, chip, saeCaPath, ownerSpki);
            return null;
        }
        if (raw.equals("REPLACE")) {
            runOwnerReplace(sc, chip, ownerSpki);
            return null;
        }
        if (raw.equals("CLIENT INFO") || raw.startsWith("CLIENT INFO ") || raw.equals("CLIENTINFO")) {
            PeerCommands.clientInfo(sc, chip, stripped);
            return null;
        }
        if (raw.equals("PEER") || raw.startsWith("PEER ")) {
            PeerCommands.run(sc, chip, stripped);
            return null;
        }
        if (raw.equals("HELP") || raw.equals("?")) {
            printCommandHelp();
            return null;
        }
        runRawCommand(chip, stripped);
        return null;
    }

    private static void runRawCommand(ChipService chip, String line) throws Exception {
        if (isTlsArming(line)) {
            ConsoleStyle.errResult(commandLabel(line),
                    "That chip line arms TLS and is not sent as a console command.");
            ConsoleStyle.note("Use ENCRYPT, DECRYPT, PEER ADD, PEER REMOVE, INIT LAB, or INIT PROD.");
            ConsoleStyle.note("Provision is SaeNode.");
            return;
        }
        ConsoleStyle.reply(commandLabel(line), chip.transact(line));
    }

    private static byte[] runEncryptFlow(Scanner sc, ChipService chip) throws Exception {
        String pin = ConsoleIo.readPin(sc);
        if (pin == null) {
            return null;
        }
        String message = ConsoleIo.readLine(sc, "Message: ");
        if (message == null) {
            return null;
        }
        if (message.isEmpty()) {
            ConsoleStyle.errResult("ENCRYPT", "Message must not be empty.");
            return null;
        }
        try {
            byte[] raw = chip.encrypt(pin, message);
            ConsoleStyle.okResult("ENCRYPT", "ok");
            ConsoleStyle.data(SeBytes.toHex(raw));
            return raw;
        } catch (SecureOtp.OtpException e) {
            ConsoleStyle.errResult("ENCRYPT", e.getMessage());
            return null;
        }
    }

    private static void runDecryptFlow(Scanner sc, ChipService chip, byte[] lastEncryptReply)
            throws Exception {
        String pin = ConsoleIo.readPin(sc);
        if (pin == null) {
            return;
        }
        byte[] decryptReplyRaw = ConsoleIo.readEncryptReplyHex(sc, lastEncryptReply);
        if (decryptReplyRaw == null) {
            return;
        }
        try {
            byte[] plaintext = chip.decrypt(pin, decryptReplyRaw);
            ConsoleStyle.okResult("DECRYPT", "ok");
            ConsoleStyle.info(new String(plaintext, StandardCharsets.UTF_8));
        } catch (SecureOtp.OtpException e) {
            ConsoleStyle.errResult("DECRYPT", e.getMessage());
        }
    }

    private static void runOwnerSet(
            Scanner sc, ChipService chip, Path saeCa, byte[] ownerSpki
    ) throws Exception {
        String pw = ChipInit.readOwnerPassword(sc);
        if (pw == null) {
            return;
        }
        byte[] pwBytes = pw.getBytes(StandardCharsets.US_ASCII);
        byte[] saeCaDer = PeerCertHash.loadCert(saeCa).getEncoded();
        switch (chip.ownerSet(pwBytes, ownerSpki, saeCaDer)) {
            case ChipInit.OwnerSetResult.AlreadyEnrolled ignored ->
                    ConsoleStyle.errResult("OWNER", "refused (already enrolled). Use REPLACE.");
            case ChipInit.OwnerSetResult.Failed failed ->
                    ConsoleStyle.errResult("OWNER", failed.detail());
            case ChipInit.OwnerSetResult.Ok ignored ->
                    ConsoleStyle.okResult("OWNER", "ok");
        }
    }

    private static void runOwnerReplace(Scanner sc, ChipService chip, byte[] ownerSpki)
            throws Exception {
        String oldPw = ConsoleIo.readRequired(sc, "Current owner password (device renew): ");
        if (oldPw == null) {
            return;
        }
        String newPw = ChipInit.readOwnerPassword(sc, ChipInit.NEW_OWNER_PASSWORD_PROMPT);
        if (newPw == null) {
            return;
        }
        byte[] newBytes = newPw.getBytes(StandardCharsets.US_ASCII);
        SeManage.Reply r = chip.ownerReplace(
                oldPw.getBytes(StandardCharsets.US_ASCII), newBytes, ownerSpki);
        if (!r.ok()) {
            if (r.status() == SeManage.PW_FAIL) {
                ConsoleStyle.errResult("REPLACE", "current owner password is wrong "
                        + "(each device keeps its own password from the INIT LAB, INIT PROD, or OWNER that enrolled it).");
            } else {
                ConsoleStyle.errResult("REPLACE", r.msg());
            }
            return;
        }
        ConsoleStyle.okResult("REPLACE", "ok");
    }

    private static void runInsertSignedCsr(ChipService chip, Path deviceCert) throws Exception {
        if (!Files.isRegularFile(deviceCert)) {
            ConsoleStyle.errResult("INSERT SIGNED CSR",
                    "needs a signed device cert at USERAPP_DEVICE_CERT (" + deviceCert + ").");
            return;
        }
        byte[] certDer = PeerCertHash.loadCert(deviceCert).getEncoded();
        SeManage.Reply r = chip.insertSignedCsr(certDer);
        if (!r.ok()) {
            ConsoleStyle.errResult("INSERT SIGNED CSR", r.describe());
            return;
        }
        ConsoleStyle.okResult("INSERT SIGNED CSR", r.msg().isBlank() ? "ok" : r.msg());
    }

    private static void runPairingExport(Scanner sc, ChipInit.ChipPort chip, Path deviceCert) throws Exception {
        ChipInit.EnrollResult r = ChipInit.exportPairing(sc, chip, ChipInit.FILE_CERTS, deviceCert);
        if (!r.ok()) {
            ConsoleStyle.errResult("PAIRING EXPORT", r.message());
            return;
        }
        ConsoleStyle.okResult("PAIRING EXPORT", resultBody("PAIRING EXPORT", r.message()));
    }

    private static void runPairingLoad(Scanner sc, ChipInit.ChipPort chip, Path deviceCert) throws Exception {
        ChipInit.EnrollResult r = ChipInit.loadPairing(sc, chip, ChipInit.FILE_CERTS, deviceCert);
        if (!r.ok()) {
            ConsoleStyle.errResult("PAIRING LOAD", r.message());
            return;
        }
        ConsoleStyle.okResult("PAIRING LOAD", resultBody("PAIRING LOAD", r.message()));
    }

    private static String resultBody(String command, String message) {
        if (message == null || message.isBlank()) {
            return "ok";
        }
        String body = message.strip();
        if (body.regionMatches(true, 0, command, 0, command.length())) {
            String rest = body.substring(command.length()).strip();
            if (rest.startsWith(":")) {
                rest = rest.substring(1).strip();
            }
            return rest.isEmpty() ? "ok" : rest;
        }
        return body;
    }

    static String commandLabel(String stripped) {
        if (stripped == null || stripped.isBlank()) {
            return "COMMAND";
        }
        String raw = stripped.strip().replaceAll("\\s+", " ").toUpperCase(Locale.ROOT);
        return switch (raw) {
            case "E" -> "ENCRYPT";
            case "D" -> "DECRYPT";
            case "OTP STATUS", "OTPSTATUS" -> "STATUS";
            case "INITLAB" -> "INIT LAB";
            case "INITPROD" -> "INIT PROD";
            case "CSREXPORT" -> "CSR EXPORT";
            case "INSERTSIGNEDCSR" -> "INSERT SIGNED CSR";
            case "PAIRINGEXPORT" -> "PAIRING EXPORT";
            case "PAIRINGLOAD" -> "PAIRING LOAD";
            case "CLIENTINFO" -> "CLIENT INFO";
            case "?" -> "HELP";
            default -> raw;
        };
    }

    /** Short command list, reprinted under the previous result. */
    private static void printCommandMenu() {
        AppLogging.terminalOut().println();
        ConsoleStyle.rule();
        ConsoleStyle.menuTitle("COMMANDS");
        ConsoleStyle.menuRow("INIT", "LAB | PROD");
        ConsoleStyle.menuRow("STANDALONE", "CSR EXPORT | INSERT SIGNED CSR");
        ConsoleStyle.menuRow("", "PAIRING EXPORT | PAIRING LOAD | OWNER | REPLACE");
        ConsoleStyle.menuRow("USAGE", "ENCRYPT | DECRYPT | STATUS");
        ConsoleStyle.menuRow("PEERS", "PEER ADD | REMOVE | LIST | CARD");
        ConsoleStyle.menuRow("TROPIC", "PING | INFO | PUB | KEM PUB");
        ConsoleStyle.menuRow("", "TROPIC OTP STATUS");
        ConsoleStyle.menuRow("CHIP", "CLIENT INFO | CLIENT CSR | HELP");
        ConsoleStyle.menuRow("QUIT", "quit | q | exit");
        ConsoleStyle.rule();
        ConsoleStyle.prompt("APP> ");
    }

    private static void printCommandHelp() {
        AppLogging.terminalOut().println();
        ConsoleStyle.menuTitle("command interface v" + ConsoleStyle.COMMAND_INTERFACE_VERSION);
        AppLogging.terminalOut().println();
        ConsoleStyle.section("INIT");
        ConsoleStyle.helpItem("INIT LAB", "full enroll; local CA signs and installs the cert; never pairs");
        ConsoleStyle.helpItem("INIT PROD",
                "no local sign; optional pairing (may burn factory SH0); if pairing-key.hex is present, INIT PROD can reuse it after an MCU erase; PAIRING EXPORT is required before a reflash");
        AppLogging.terminalOut().println();
        ConsoleStyle.section("STANDALONE");
        ConsoleStyle.helpItem("CSR EXPORT", "write client-csr.hex only; does not sign or install");
        ConsoleStyle.helpItem("INSERT SIGNED CSR", "install the signed device cert");
        ConsoleStyle.helpItem("PAIRING EXPORT",
                "write a password-wrapped pairing blob; required before a reflash or L3 pairing is lost");
        ConsoleStyle.helpItem("PAIRING LOAD",
                "restore L3 only from the pairing blob (run OWNER first); does not wipe Tropic; deletes the file only on success");
        ConsoleStyle.helpItem("OWNER", "enroll this app as owner");
        ConsoleStyle.helpItem("REPLACE", "change the owner password");
        AppLogging.terminalOut().println();
        ConsoleStyle.section("USAGE");
        ConsoleStyle.helpItem("ENCRYPT (E)", "Tropic PIN + message; print the encrypt reply hex");
        ConsoleStyle.helpItem("DECRYPT (D)", "Tropic PIN + reply hex; empty reuses the last encrypt");
        ConsoleStyle.helpItem("STATUS", "remaining OTP capacity");
        AppLogging.terminalOut().println();
        ConsoleStyle.section("PEERS");
        ConsoleStyle.helpItem("PEER ADD", "nickname, 96-hex hash, Tropic pad length");
        ConsoleStyle.helpItem("PEER REMOVE", "drop a peer by nickname");
        ConsoleStyle.helpItem("PEER LIST", "show enrolled peers");
        ConsoleStyle.helpItem("PEER CARD", "paste block for the other UserApp");
        AppLogging.terminalOut().println();
        ConsoleStyle.section("TROPIC");
        ConsoleStyle.helpItem("TROPIC PING", "check that the Tropic chip answers");
        ConsoleStyle.helpItem("TROPIC INFO", "chip identity");
        ConsoleStyle.helpItem("TROPIC PUB", "ECC public key");
        ConsoleStyle.helpItem("TROPIC KEM PUB", "ML-KEM public key");
        ConsoleStyle.helpItem("TROPIC OTP STATUS", "remaining pad bytes (same as STATUS)");
        AppLogging.terminalOut().println();
        ConsoleStyle.section("CHIP");
        ConsoleStyle.helpItem("CLIENT INFO", "Name, Hash, Tropic pad (not a paste block)");
        ConsoleStyle.helpItem("CLIENT CSR", "raw on-chip ML-DSA public key");
        ConsoleStyle.helpItem("HELP", "this text (? is the same)");
        AppLogging.terminalOut().println();
        ConsoleStyle.section("QUIT");
        ConsoleStyle.helpItem("quit, q, exit", "leave");
        AppLogging.terminalOut().println();
        ConsoleStyle.note("Other lines are sent to the chip.");
        ConsoleStyle.note("Raw PROVISION, ENCRYPT, DECRYPT, and MANAGE device commands are not passed through; they arm TLS.");
    }

    private static boolean isInsertSignedCsr(String raw) {
        if (raw == null) {
            return false;
        }
        String cmd = raw.strip().replaceAll("\\s+", " ");
        return cmd.equals("INSERT SIGNED CSR") || cmd.equals("INSERTSIGNEDCSR");
    }

    private static boolean isPairingExport(String raw) {
        if (raw == null) {
            return false;
        }
        String cmd = raw.strip().replaceAll("\\s+", " ");
        return cmd.equals("PAIRING EXPORT") || cmd.equals("PAIRINGEXPORT");
    }

    private static boolean isPairingLoad(String raw) {
        if (raw == null) {
            return false;
        }
        String cmd = raw.strip().replaceAll("\\s+", " ");
        return cmd.equals("PAIRING LOAD") || cmd.equals("PAIRINGLOAD");
    }

    private static boolean isQuit(String raw) {
        String upper = raw.strip().toUpperCase(Locale.ROOT);
        return upper.equals("QUIT") || upper.equals("Q") || upper.equals("EXIT");
    }

    private static boolean isTlsArming(String line) {
        String first = line.strip().split("\\s+", 2)[0];
        return first.equalsIgnoreCase("PROVISION")
                || first.equalsIgnoreCase("ENCRYPT")
                || first.equalsIgnoreCase("DECRYPT")
                || first.equalsIgnoreCase("MANAGE");
    }

    private static String deviceCnFor(Path deviceCert) {
        Path parent = deviceCert.getParent();
        if (parent != null && "client2".equals(parent.getFileName().toString())) {
            return SoftwareLeaf.DEVICE_CLIENT_CN_2;
        }
        return SoftwareLeaf.DEVICE_CLIENT_CN;
    }

    private static Path certPath(Path certsDir, String env, String defaultRel) {
        String spec = envOrDefault(env, defaultRel);
        Path path = Path.of(spec);
        return path.isAbsolute() ? path.normalize() : certsDir.resolve(spec).normalize();
    }

    private static String envOrDefault(String name, String defaultValue) {
        String v = System.getenv(name);
        return (v == null || v.isBlank()) ? defaultValue : v.trim();
    }

    /** Holds CDC for chip console / INIT / OTP for the life of this process. */
    private static final class UsbSession implements AutoCloseable {
        private final String serialPort;
        private final int baudRate;
        private SeUsbLink link;

        private UsbSession(String serialPort, int baudRate) {
            this.serialPort = serialPort;
            this.baudRate = baudRate;
        }

        private SeUsbLink require() throws InterruptedException, IOException {
            if (link != null && !link.isOpen()) {
                close();
            }
            if (link == null) {
                link = SeUsbLink.open(serialPort, baudRate);
            }
            return link;
        }

        @Override
        public void close() {
            if (link != null) {
                link.close();
                link = null;
            }
        }
    }
}
