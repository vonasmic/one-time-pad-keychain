package fel.cvut.userapp;

import fel.cvut.se.SeBytes;
import fel.cvut.se.SeConstants;
import fel.cvut.se.SeManage;
import fel.cvut.tls.SoftwareLeaf;
import fel.cvut.usb.SeUsbLink;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

import javax.net.ssl.SSLContext;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.channels.Channels;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.Security;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.EnumSet;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.Scanner;
import java.util.function.Function;

/**
 * Chip enrollment as one sequence. LAB signs the on-chip ML-DSA CSR with the
 * local client CA, installs via INSERT SIGNED CSR, and never pairs. PROD writes
 * the CSR only (no install); the operator runs INSERT SIGNED CSR after an
 * external CA signs. PROD may burn factory SH0 over MANAGE. The pairing
 * private key stays in the token until PAIRING EXPORT writes a password-wrapped
 * blob to pairing-key.hex. After an MCU erase, INIT PROD can reuse that blob,
 * restore L3, wipe leftover Tropic user data, and finish enrollment. USB is
 * {@link ChipPort}; cert files are {@link Certs}.
 */
final class ChipInit {

    enum Profile {
        LAB {
            @Override
            boolean replaceOccupiedEcc() {
                return false;
            }

            @Override
            boolean signLocally() {
                return true;
            }

            @Override
            boolean allowPairing() {
                return false;
            }
        },
        PROD {
            @Override
            boolean replaceOccupiedEcc() {
                return true;
            }

            @Override
            boolean signLocally() {
                return false;
            }

            @Override
            boolean allowPairing() {
                return true;
            }
        };

        abstract boolean replaceOccupiedEcc();

        abstract boolean signLocally();

        abstract boolean allowPairing();
    }

    sealed interface OwnerSetResult {
        record AlreadyEnrolled() implements OwnerSetResult {
        }

        record Ok() implements OwnerSetResult {
        }

        record Failed(String detail) implements OwnerSetResult {
        }
    }

    interface ChipPort {
        OwnerSetResult ownerSet(byte[] password, byte[] spki, byte[] saeCa) throws Exception;

        Optional<byte[]> tropicPub() throws Exception;

        /** Present when KEM INIT has already stored the ML-KEM public key (slot 510). */
        Optional<byte[]> tropicKemPub() throws Exception;

        SeManage.Reply manage(int cmd, String pin, byte[] body) throws Exception;

        byte[] clientCsrPub() throws Exception;

        /** Present when device cert + Tropic ECC exist ({@code CLIENT HASH}). */
        Optional<byte[]> clientHash() throws Exception;
    }

    interface Certs {
        byte[] signLab(Path clientCaP12, String clientCaP12Password, byte[] csrPub, String deviceCn)
                throws Exception;

        void writePem(byte[] certDer, Path path) throws Exception;

        void writeCsrHex(Path path, byte[] pub) throws IOException;

        void writePairingBlobHex(Path path, byte[] blob) throws IOException;

        byte[] readPairingBlobHex(Path path) throws IOException;

        void deletePairingBlob(Path path) throws IOException;

        boolean isRegularFile(Path path);
    }

    record EnrollRequest(
            byte[] resetPassword,
            String pin,
            Optional<Integer> pairingSlot,
            Path deviceCert,
            Path clientCaP12,
            String clientCaP12Password,
            String deviceCn,
            byte[] ownerSpki,
            byte[] saeCaDer
    ) {
        EnrollRequest {
            Objects.requireNonNull(resetPassword, "resetPassword");
            Objects.requireNonNull(pin, "pin");
            Objects.requireNonNull(pairingSlot, "pairingSlot");
            Objects.requireNonNull(deviceCert, "deviceCert");
            Objects.requireNonNull(deviceCn, "deviceCn");
            Objects.requireNonNull(ownerSpki, "ownerSpki");
            Objects.requireNonNull(saeCaDer, "saeCaDer");
        }
    }

    record EnrollResult(boolean ok, String stoppedAt, String message) {
        static EnrollResult ok(String message) {
            return new EnrollResult(true, null, message);
        }

        static EnrollResult stop(String at, String message) {
            return new EnrollResult(false, at, message);
        }
    }

    static final Certs FILE_CERTS = new FileCerts();

    static final String MSG_KEM_ALREADY_PROVISIONED =
            "ML-KEM is already provisioned (TROPIC KEM PUB shows the KEM slot). "
                    + "INIT LAB and INIT PROD cannot change the Tropic PIN. "
                    + "Use REPLACE to change the owner password. "
                    + "Use PEER ADD, PEER REMOVE, or INSERT SIGNED CSR for other enrollment changes.";

    static final String OWNER_PASSWORD_PROMPT =
            "Owner password for device renew (not attempt-locked — use a strong password; 8-64 printable ASCII): ";
    static final String NEW_OWNER_PASSWORD_PROMPT =
            "New owner password for device renew (not attempt-locked — use a strong password; 8-64 printable ASCII): ";
    static final String OWNER_PASSWORD_CONFIRM_PROMPT = "Confirm owner password: ";
    /** {@code SE_TROPIC_PIN_ROUNDS}: 7 on silicon, 4 in the host model; the device does not report it. */
    static final String TROPIC_PIN_ATTEMPTS = "7 attempts on silicon, 4 in the host model";
    static final String TROPIC_PIN_PROMPT =
            "Tropic PIN for encrypt/decrypt (" + TROPIC_PIN_ATTEMPTS + "; 8-16 printable ASCII): ";
    static final String TROPIC_PIN_CONFIRM_PROMPT = "Confirm Tropic PIN: ";

    private ChipInit() {
    }

    static void run(Scanner sc, SeUsbLink usb, Function<Scanner, String> readPin,
                    SSLContext ctx, Path deviceCert, Path saeCa, Path clientCaP12,
                    String clientCaP12Password, String deviceCn, byte[] ownerSpki, Profile profile)
            throws Exception {
        printWizard(profile);

        OwnerAuth chip = new OwnerAuth(usb, ctx);
        EnrollResult preflight = refuseIfKemProvisioned(chip);
        if (!preflight.ok()) {
            ConsoleStyle.errResult("INIT " + profile, "refused: " + preflight.message());
            return;
        }

        boolean reusePairing = false;
        byte[] exportPassword = null;
        byte[] pairingBlob = null;
        if (profile == Profile.PROD && FILE_CERTS.isRegularFile(pairingKeyPath(deviceCert))) {
            Boolean reuse = readReusePairing(sc);
            if (reuse == null) {
                return;
            }
            reusePairing = reuse;
            if (!reusePairing) {
                ConsoleStyle.must("Without PAIRING LOAD, a burned factory SH0 cannot open L3.");
            }
        }

        String resetPw = readOwnerPassword(sc);
        if (resetPw == null) {
            return;
        }
        if (reusePairing) {
            String exportPw = readLoadExportPassword(sc);
            if (exportPw == null) {
                return;
            }
            exportPassword = exportPw.getBytes(StandardCharsets.US_ASCII);
            try {
                pairingBlob = FILE_CERTS.readPairingBlobHex(pairingKeyPath(deviceCert));
            } catch (IOException e) {
                java.util.Arrays.fill(exportPassword, (byte) 0);
                ConsoleStyle.errResult("INIT PROD", "refused: " + e.getMessage());
                return;
            }
        }
        String pin = readConfirmedPin(sc, readPin);
        if (pin == null) {
            wipeRestoreSecrets(exportPassword, pairingBlob);
            return;
        }
        Optional<Integer> slot = Optional.empty();
        if (!reusePairing && profile.allowPairing()) {
            slot = readPairingSlot(sc);
            if (slot == null) {
                wipeRestoreSecrets(exportPassword, pairingBlob);
                return;
            }
        }

        ConsoleStyle.prompt("Type YES to continue (anything else cancels): ");
        if (!sc.hasNextLine()) {
            wipeRestoreSecrets(exportPassword, pairingBlob);
            return;
        }
        if (!"YES".equals(sc.nextLine().trim())) {
            wipeRestoreSecrets(exportPassword, pairingBlob);
            ConsoleStyle.warn("INIT " + profile + ": cancelled.");
            return;
        }

        EnrollRequest req = new EnrollRequest(
                resetPw.getBytes(StandardCharsets.US_ASCII),
                pin,
                slot,
                deviceCert,
                clientCaP12,
                clientCaP12Password,
                deviceCn,
                ownerSpki,
                derCert(saeCa));
        EnrollResult result;
        try {
            result = reusePairing
                    ? enrollRestore(chip, FILE_CERTS, profile, req, exportPassword, pairingBlob)
                    : enroll(chip, FILE_CERTS, profile, req);
        } finally {
            wipeRestoreSecrets(exportPassword, pairingBlob);
        }
        if (!result.ok()) {
            if ("INIT".equals(result.stoppedAt())) {
                ConsoleStyle.errResult("INIT " + profile, "refused: " + result.message());
            } else {
                ConsoleStyle.errResult("INIT " + profile, "stopped during "
                        + stepLabel(result.stoppedAt()) + ": " + result.message());
            }
        } else if (result.message() != null && !result.message().isBlank()) {
            ConsoleStyle.okBlock("INIT " + profile, result.message());
        }
    }

    /**
     * Typed LAB/PROD pipeline. USB text stays behind {@link ChipPort}.
     */
    static EnrollResult enroll(ChipPort chip, Certs certs, Profile profile, EnrollRequest req)
            throws Exception {
        Objects.requireNonNull(chip, "chip");
        Objects.requireNonNull(certs, "certs");
        Objects.requireNonNull(profile, "profile");
        Objects.requireNonNull(req, "req");

        EnrollResult preflight = refuseIfKemProvisioned(chip);
        if (!preflight.ok()) {
            return preflight;
        }

        switch (chip.ownerSet(req.resetPassword(), req.ownerSpki(), req.saeCaDer())) {
            case OwnerSetResult.Failed failed -> {
                return EnrollResult.stop("OWNER SET", failed.detail());
            }
            case OwnerSetResult.AlreadyEnrolled ignored -> {
                ConsoleStyle.warn("Owner already enrolled");
            }
            case OwnerSetResult.Ok ignored -> {
                ConsoleStyle.ok("Owner enrolled");
            }
        }

        Optional<byte[]> eccPub = chip.tropicPub();
        if (eccPub.isPresent()) {
            if (profile.replaceOccupiedEcc()) {
                SeManage.Reply replaced = chip.manage(SeManage.CMD_KEYGEN, null, null);
                if (!replaced.ok()) {
                    return EnrollResult.stop("KEYGEN", replaced.describe());
                }
                ConsoleStyle.ok("Tropic ECC key replaced");
            } else {
                ConsoleStyle.warn("Tropic ECC key left unchanged (slot occupied)");
            }
        } else {
            SeManage.Reply generated = chip.manage(SeManage.CMD_KEYGEN, null, null);
            if (!generated.ok()) {
                return EnrollResult.stop("KEYGEN", generated.describe());
            }
            ConsoleStyle.ok("Tropic ECC key generated");
        }

        SeManage.Reply kem = chip.manage(SeManage.CMD_KEM_INIT, req.pin(), null);
        if (!kem.ok()) {
            return EnrollResult.stop("KEM INIT", kem.describe());
        }
        ConsoleStyle.ok("Tropic PIN set");

        byte[] csrPub;
        try {
            csrPub = exportClientCsr(chip, certs, req.deviceCert());
        } catch (IOException e) {
            return EnrollResult.stop("CLIENT CSR", e.getMessage());
        }

        if (profile.signLocally()) {
            if (req.clientCaP12() == null || !certs.isRegularFile(req.clientCaP12())) {
                return EnrollResult.stop("INSERT SIGNED CSR", "INIT LAB needs the local client CA PKCS#12 at "
                        + req.clientCaP12());
            }
            if (req.clientCaP12Password() == null || req.clientCaP12Password().isEmpty()) {
                return EnrollResult.stop("INSERT SIGNED CSR",
                        "INIT LAB needs the client CA PKCS#12 password "
                                + "(set USERAPP_CLIENT_CA_P12_PASSWORD at startup)");
            }
            byte[] issued = certs.signLab(
                    req.clientCaP12(), req.clientCaP12Password(), csrPub, req.deviceCn());
            certs.writePem(issued, req.deviceCert());
            EnrollResult installed = insertSignedCsr(chip, issued);
            if (!installed.ok()) {
                return installed;
            }
        } else {
            ConsoleStyle.warn("INIT PROD: CSR written; run INSERT SIGNED CSR after the authority signs it.");
        }

        if (!profile.allowPairing() || req.pairingSlot().isEmpty()) {
            return finishEnrollment(chip, profile,
                    "INIT " + profile + " finished (pairing unchanged; factory SH0 not burned).");
        }

        SeManage.Reply pairing = chip.manage(
                SeManage.CMD_PAIRING, null,
                SeManage.encodePairingBody(req.pairingSlot().orElseThrow()));
        if (!pairing.ok()) {
            ConsoleStyle.must("If the token kept a pairing key, run PAIRING EXPORT before a reflash. "
                    + "Without that export, L3 pairing is lost after an MCU erase.");
            return EnrollResult.stop("PAIRING", pairing.describe());
        }
        if (!SeManage.pairingOkMsg(pairing.msg())) {
            ConsoleStyle.must("If the token kept a pairing key, run PAIRING EXPORT before a reflash. "
                    + "Without that export, L3 pairing is lost after an MCU erase.");
            return EnrollResult.stop("PAIRING", pairing.describe());
        }
        ConsoleStyle.must("Before a reflash you must run PAIRING EXPORT. "
                + "Without that export, L3 pairing is lost after an MCU erase. "
                + "Export just before the reflash.");
        return finishEnrollment(chip, profile, "INIT PROD finished (pairing key stays in the token).");
    }

    /**
     * INIT PROD restore after an MCU wipe. Reuses the exported pairing, wipes
     * leftover Tropic user data, then finishes enrollment with a new PIN.
     * pairing-key.hex is deleted only after every step succeeds.
     */
    static EnrollResult enrollRestore(ChipPort chip, Certs certs, Profile profile, EnrollRequest req,
                                      byte[] exportPassword, byte[] blob)
            throws Exception {
        Objects.requireNonNull(chip, "chip");
        Objects.requireNonNull(certs, "certs");
        Objects.requireNonNull(profile, "profile");
        Objects.requireNonNull(req, "req");
        Objects.requireNonNull(exportPassword, "exportPassword");
        Objects.requireNonNull(blob, "blob");

        EnrollResult preflight = refuseIfKemProvisioned(chip);
        if (!preflight.ok()) {
            return preflight;
        }
        if (profile != Profile.PROD) {
            return EnrollResult.stop("INIT", "pairing restore is INIT PROD only");
        }

        switch (chip.ownerSet(req.resetPassword(), req.ownerSpki(), req.saeCaDer())) {
            case OwnerSetResult.Failed failed -> {
                return EnrollResult.stop("OWNER SET", failed.detail());
            }
            case OwnerSetResult.AlreadyEnrolled ignored -> {
                ConsoleStyle.warn("Owner already enrolled");
            }
            case OwnerSetResult.Ok ignored -> {
                ConsoleStyle.ok("Owner enrolled");
            }
        }

        SeManage.Reply load = chip.manage(
                SeManage.CMD_PAIRING_LOAD, null, SeManage.encodePairingLoadBody(exportPassword, blob));
        if (!load.ok()) {
            if (!"pairing present".equals(load.msg())) {
                return EnrollResult.stop("PAIRING LOAD", load.describe());
            }
            ConsoleStyle.warn("Pairing already present; continuing restore.");
        } else {
            ConsoleStyle.ok("PAIRING LOAD ok");
        }

        SeManage.Reply reset = chip.manage(SeManage.CMD_TROPIC_RESET, null, null);
        if (!reset.ok()) {
            return EnrollResult.stop("TROPIC RESET", reset.describe());
        }
        ConsoleStyle.ok("Tropic user data reset");

        SeManage.Reply generated = chip.manage(SeManage.CMD_KEYGEN, null, null);
        if (!generated.ok()) {
            return EnrollResult.stop("KEYGEN", generated.describe());
        }
        ConsoleStyle.ok("Tropic ECC key generated");

        SeManage.Reply kem = chip.manage(SeManage.CMD_KEM_INIT, req.pin(), null);
        if (!kem.ok()) {
            return EnrollResult.stop("KEM INIT", kem.describe());
        }
        ConsoleStyle.ok("Tropic PIN set");

        try {
            exportClientCsr(chip, certs, req.deviceCert());
        } catch (IOException e) {
            return EnrollResult.stop("CLIENT CSR", e.getMessage());
        }
        ConsoleStyle.warn("INIT PROD: CSR written; run INSERT SIGNED CSR after the authority signs it.");

        Path pairingPath = pairingKeyPath(req.deviceCert());
        ConsoleStyle.must("INIT PROD restore succeeded. pairing-key.hex will be deleted. "
                + "Before the next reflash you must run PAIRING EXPORT again. "
                + "Without that export, L3 pairing is lost after an MCU erase.");
        certs.deletePairingBlob(pairingPath);
        return finishEnrollment(chip, profile,
                "INIT PROD finished (existing pairing reused; pairing key stays in the token).");
    }

    /**
     * Standalone PAIRING EXPORT. The token wraps the key; UserApp writes only the blob.
     */
    static EnrollResult exportPairing(Scanner sc, ChipPort chip, Certs certs, Path deviceCert)
            throws Exception {
        Objects.requireNonNull(sc, "sc");
        Objects.requireNonNull(chip, "chip");
        Objects.requireNonNull(certs, "certs");
        Objects.requireNonNull(deviceCert, "deviceCert");
        String pw = readExportPassword(sc);
        if (pw == null) {
            return EnrollResult.stop("PAIRING EXPORT", "pairing export password was not confirmed");
        }
        byte[] password = pw.getBytes(StandardCharsets.US_ASCII);
        SeManage.Reply reply = chip.manage(
                SeManage.CMD_PAIRING_EXPORT, null, SeManage.encodePairingExportBody(password));
        java.util.Arrays.fill(password, (byte) 0);
        if (!reply.ok()) {
            return EnrollResult.stop("PAIRING EXPORT", reply.describe());
        }
        byte[] blob;
        try {
            blob = SeManage.parsePairingExportMsg(reply.msg());
        } catch (IllegalArgumentException e) {
            return EnrollResult.stop("PAIRING EXPORT", "pairing export blob was not in the reply");
        }
        Path pairingPath = pairingKeyPath(deviceCert);
        try {
            certs.writePairingBlobHex(pairingPath, blob);
        } finally {
            java.util.Arrays.fill(blob, (byte) 0);
        }
        ConsoleStyle.ok("Pairing blob saved to " + pairingPath);
        ConsoleStyle.must("Keep pairing-key.hex until PAIRING LOAD succeeds. "
                + "A reflash without this export loses L3 pairing.");
        return EnrollResult.ok("PAIRING EXPORT saved " + pairingPath);
    }

    /**
     * Standalone PAIRING LOAD. On success the blob file is deleted.
     */
    static EnrollResult loadPairing(Scanner sc, ChipPort chip, Certs certs, Path deviceCert)
            throws Exception {
        Objects.requireNonNull(sc, "sc");
        Objects.requireNonNull(chip, "chip");
        Objects.requireNonNull(certs, "certs");
        Objects.requireNonNull(deviceCert, "deviceCert");
        Path pairingPath = pairingKeyPath(deviceCert);
        if (!certs.isRegularFile(pairingPath)) {
            return EnrollResult.stop("PAIRING LOAD",
                    "PAIRING LOAD needs pairing-key.hex next to USERAPP_DEVICE_CERT ("
                            + pairingPath + "). After a reflash: INIT PROD can reuse that file, "
                            + "or run OWNER then PAIRING LOAD for L3 only.");
        }
        byte[] blob = certs.readPairingBlobHex(pairingPath);
        try {
            ConsoleStyle.prompt("Pairing export password: ");
            if (!sc.hasNextLine()) {
                return EnrollResult.stop("PAIRING LOAD", "pairing export password missing");
            }
            String pw = sc.nextLine();
            byte[] password = pw.getBytes(StandardCharsets.US_ASCII);
            if (!SeManage.passwordOk(password)) {
                java.util.Arrays.fill(password, (byte) 0);
                return EnrollResult.stop("PAIRING LOAD",
                        "Pairing export password must be 8–64 printable ASCII characters.");
            }
            SeManage.Reply reply = chip.manage(
                    SeManage.CMD_PAIRING_LOAD, null, SeManage.encodePairingLoadBody(password, blob));
            java.util.Arrays.fill(password, (byte) 0);
            if (!reply.ok()) {
                return EnrollResult.stop("PAIRING LOAD", reply.describe());
            }
            ConsoleStyle.must("PAIRING LOAD succeeded. pairing-key.hex will be deleted. "
                    + "Before the next reflash you must run PAIRING EXPORT again. "
                    + "Without that export, L3 pairing is lost after an MCU erase.");
            certs.deletePairingBlob(pairingPath);
            return EnrollResult.ok("PAIRING LOAD ok");
        } finally {
            java.util.Arrays.fill(blob, (byte) 0);
        }
    }

    /**
     * LAB installs a device cert, so {@code CLIENT HASH} can succeed.
     * INIT PROD finishes after the CSR write; the hash is available after
     * INSERT SIGNED CSR.
     */
    private static EnrollResult finishEnrollment(ChipPort chip, Profile profile, String done)
            throws Exception {
        if (!profile.signLocally()) {
            return EnrollResult.ok(done);
        }
        return finishWithClientHash(chip, done);
    }

    private static EnrollResult finishWithClientHash(ChipPort chip, String done) throws Exception {
        Optional<byte[]> hash = chip.clientHash();
        if (hash.isEmpty()) {
            return EnrollResult.ok(done + "\nClient hash unavailable (needs a device cert and a Tropic ECC key).");
        }
        return EnrollResult.ok(done + "\nClient hash (96 hex):\n" + SeBytes.toHex(hash.get()));
    }

    /** CLIENT CSR dump used by INIT and {@code CSR EXPORT}. Does not sign or install. */
    static byte[] exportClientCsr(ChipPort chip, Certs certs, Path deviceCert) throws Exception {
        byte[] csrPub = chip.clientCsrPub();
        if (csrPub == null) {
            throw new IOException("could not parse device public key");
        }
        if (csrPub.length != SeConstants.MLDSA_PUB_LEN) {
            throw new IOException("CLIENT CSR truncated (" + csrPub.length + " of "
                    + SeConstants.MLDSA_PUB_LEN + " bytes)");
        }
        if (isAllZero(csrPub)) {
            throw new IOException(
                    "device returned an all-zero public key");
        }
        Path clientDir = deviceCert.getParent() == null ? Path.of(".") : deviceCert.getParent();
        certs.writeCsrHex(clientDir.resolve("client-csr.hex"), csrPub);
        ConsoleStyle.ok("Client CSR written (" + csrPub.length + " bytes)");
        return csrPub;
    }

    static EnrollResult insertSignedCsr(ChipPort chip, byte[] certDer) throws Exception {
        SeManage.Reply inserted = chip.manage(
                SeManage.CMD_INSERT_SIGNED_CSR, null, SeManage.encodeDeviceCertBody(certDer));
        if (!inserted.ok()) {
            return EnrollResult.stop("INSERT SIGNED CSR", inserted.describe());
        }
        ConsoleStyle.ok("INSERT SIGNED CSR ok");
        return EnrollResult.ok(inserted.msg());
    }

    static EnrollResult refuseIfKemProvisioned(ChipPort chip) throws Exception {
        if (chip.tropicKemPub().isPresent()) {
            return EnrollResult.stop("INIT", MSG_KEM_ALREADY_PROVISIONED);
        }
        return EnrollResult.ok("");
    }

    /** User-facing name for an internal enroll step. Stop tokens stay stable for tests. */
    private static String stepLabel(String stoppedAt) {
        return switch (stoppedAt) {
            case "OWNER SET" -> "owner enrollment";
            case "KEYGEN" -> "Tropic ECC key";
            case "KEM INIT" -> "Tropic PIN";
            case "CLIENT CSR" -> "CSR export";
            case "INSERT SIGNED CSR" -> "INSERT SIGNED CSR";
            case "PAIRING" -> "pairing key";
            case "PAIRING LOAD" -> "pairing restore";
            case "TROPIC RESET" -> "Tropic reset";
            default -> stoppedAt;
        };
    }

    private static void printWizard(Profile profile) {
        ConsoleStyle.section("Profile: " + profile);
        if (profile == Profile.PROD) {
            ConsoleStyle.info("""
                    INIT PROD is the production enrollment path.
                    It will not sign the device CSR with the lab client CA.
                    ENCRYPT, DECRYPT, and provisioning stay down until a signed cert
                    is installed with INSERT SIGNED CSR (not during this wizard).
                    Choosing pairing slot 1-3 burns factory SH0 and is irreversible
                    on silicon. The pairing private key stays in the token.""");
            ConsoleStyle.must("""
                    Before a reflash you must run PAIRING EXPORT. Without that export, L3
                    pairing is lost after an MCU erase. Export just before the reflash.""");
            ConsoleStyle.info("""
                    After an MCU erase, INIT PROD can reuse pairing-key.hex and finish
                    enrollment. Pads, the old PIN, and device identity stay lost.""");
        }
        String steps;
        String warnings = """
                WARNING: the Tropic PIN is for ENCRYPT and DECRYPT (%s). Losing it loses the ML-KEM seed / pad unwrap.
                WARNING: an occupied KEM slot is not overwritten (INIT %s will stop).
                """.formatted(TROPIC_PIN_ATTEMPTS, profile);
        if (profile == Profile.LAB) {
            steps = """
                    2. Generate the Tropic ECC key only if the slot is empty
                       (an occupied slot is left alone; check with TROPIC PUB)
                    3. Set the Tropic PIN used by ENCRYPT and DECRYPT (%s) if the KEM slot is empty
                    4. Write the on-chip CSR into the client folder, sign it with the local client CA,
                       and install it (same result as INSERT SIGNED CSR)
                    5. Print the client hash (same as CLIENT HASH)

                    Pairing is not run; factory SH0 stays. ENCRYPT and DECRYPT wait until the signed
                    cert is on the device (this wizard installs it).
                    """.formatted(TROPIC_PIN_ATTEMPTS);
        } else {
            steps = """
                    2. Generate or replace the Tropic ECC key
                    3. Set the Tropic PIN used by ENCRYPT and DECRYPT (%s)
                    4. Write the on-chip CSR into the client folder (no local CA sign, no install)
                    5. If pairing-key.hex is present, reuse that pairing, or skip and optionally
                       write a new pairing key in slot 1-3 (burns factory SH0). The private key
                       stays in the token. Before a reflash you must run PAIRING EXPORT, or L3
                       pairing is lost after an MCU erase.
                    6. After an authority signs the CSR, run INSERT SIGNED CSR.
                       CLIENT HASH is available only after that cert is installed.
                    """.formatted(TROPIC_PIN_ATTEMPTS);
            warnings = "WARNING: replacing an occupied ECC slot destroys the previous identity key.\n" + warnings;
        }
        ConsoleStyle.info("""
                --- INIT %s ---
                This will:
                  1. Enroll this UserApp certificate as owner if the slot is empty
                     (owner password + this app's key + SAE CA).
                     The owner password is for REPLACE; it is not attempt-locked, so use a strong one.
                %s""".formatted(profile, steps).stripTrailing());
        ConsoleStyle.warn(warnings.strip());
    }

    private static byte[] derCert(Path path) throws Exception {
        return PeerCertHash.loadCert(path).getEncoded();
    }

    static Boolean readReusePairing(Scanner sc) {
        while (true) {
            ConsoleStyle.prompt("Use existing pairing from pairing-key.hex? [y/n]: ");
            if (!sc.hasNextLine()) {
                return null;
            }
            String raw = sc.nextLine().trim();
            if (raw.equalsIgnoreCase("y") || raw.equalsIgnoreCase("yes")) {
                return Boolean.TRUE;
            }
            if (raw.equalsIgnoreCase("n") || raw.equalsIgnoreCase("no")) {
                return Boolean.FALSE;
            }
            ConsoleStyle.err("Enter y or n.");
        }
    }

    static String readLoadExportPassword(Scanner sc) {
        ConsoleStyle.prompt("Pairing export password: ");
        if (!sc.hasNextLine()) {
            return null;
        }
        String pw = sc.nextLine();
        byte[] bytes = pw.getBytes(StandardCharsets.US_ASCII);
        if (!SeManage.passwordOk(bytes)) {
            ConsoleStyle.err("Pairing export password must be 8–64 printable ASCII characters.");
            return null;
        }
        return pw;
    }

    private static void wipeRestoreSecrets(byte[] exportPassword, byte[] pairingBlob) {
        if (exportPassword != null) {
            java.util.Arrays.fill(exportPassword, (byte) 0);
        }
        if (pairingBlob != null) {
            java.util.Arrays.fill(pairingBlob, (byte) 0);
        }
    }

    static String readExportPassword(Scanner sc) {
        ConsoleStyle.prompt(
                "Pairing export password (8-64 printable ASCII; not the owner password): ");
        if (!sc.hasNextLine()) {
            return null;
        }
        String pw = sc.nextLine();
        byte[] bytes = pw.getBytes(StandardCharsets.US_ASCII);
        if (!SeManage.passwordOk(bytes)) {
            ConsoleStyle.err("Pairing export password must be 8–64 printable ASCII characters.");
            return null;
        }
        ConsoleStyle.prompt("Confirm pairing export password: ");
        if (!sc.hasNextLine()) {
            return null;
        }
        if (!pw.equals(sc.nextLine())) {
            ConsoleStyle.err("Pairing export password confirmation did not match.");
            return null;
        }
        return pw;
    }

    static String readOwnerPassword(Scanner sc) {
        return readOwnerPassword(sc, OWNER_PASSWORD_PROMPT);
    }

    static String readOwnerPassword(Scanner sc, String prompt) {
        ConsoleStyle.prompt(prompt);
        if (!sc.hasNextLine()) {
            return null;
        }
        String pw = sc.nextLine();
        byte[] bytes = pw.getBytes(StandardCharsets.US_ASCII);
        if (!SeManage.passwordOk(bytes)) {
            ConsoleStyle.err("Owner password must be 8–64 printable ASCII characters.");
            return null;
        }
        ConsoleStyle.prompt(OWNER_PASSWORD_CONFIRM_PROMPT);
        if (!sc.hasNextLine()) {
            return null;
        }
        if (!pw.equals(sc.nextLine())) {
            ConsoleStyle.err("Owner password confirmation did not match.");
            return null;
        }
        return pw;
    }

    private static String readConfirmedPin(Scanner sc, Function<Scanner, String> readPin) {
        String pin = readPin.apply(sc);
        if (pin == null) {
            return null;
        }
        ConsoleStyle.prompt(TROPIC_PIN_CONFIRM_PROMPT);
        if (!sc.hasNextLine()) {
            return null;
        }
        String again = sc.nextLine();
        if (!SeManage.pinOk(again) || !pin.equals(again)) {
            ConsoleStyle.err("Tropic PIN confirmation did not match.");
            return null;
        }
        return pin;
    }

    private static Optional<Integer> readPairingSlot(Scanner sc) {
        while (true) {
            ConsoleStyle.prompt("Pairing slot to replace SH0 [1-3], or n to skip: ");
            if (!sc.hasNextLine()) {
                return null;
            }
            Optional<Integer> choice = parsePairingChoice(sc.nextLine());
            if (choice != null) {
                return choice;
            }
            ConsoleStyle.err("Enter 1, 2, 3, or n to leave the pairing key unchanged.");
        }
    }

    /**
     * {@code 1}/{@code 2}/{@code 3} to pair, empty to skip; {@code null} if invalid.
     */
    static Optional<Integer> parsePairingChoice(String raw) {
        if (raw == null) {
            return null;
        }
        String slot = raw.trim();
        if (slot.equals("1") || slot.equals("2") || slot.equals("3")) {
            return Optional.of(Integer.parseInt(slot));
        }
        if (slot.equalsIgnoreCase("n")) {
            return Optional.empty();
        }
        return null;
    }

    static boolean isInitLab(String raw) {
        return initToken(raw, "INIT LAB", "INITLAB");
    }

    static boolean isInitProd(String raw) {
        return initToken(raw, "INIT PROD", "INITPROD");
    }

    static boolean isCsrExport(String raw) {
        return initToken(raw, "CSR EXPORT", "CSREXPORT");
    }

    private static boolean initToken(String raw, String spaced, String packed) {
        if (raw == null) {
            return false;
        }
        String cmd = raw.strip().toUpperCase(Locale.ROOT).replaceAll("\\s+", " ");
        return cmd.equals(spaced) || cmd.equals(packed);
    }

    static boolean isAllZero(byte[] data) {
        if (data == null) {
            return true;
        }
        for (byte b : data) {
            if (b != 0) {
                return false;
            }
        }
        return true;
    }

    static Path pairingKeyPath(Path deviceCert) {
        Path parent = deviceCert.getParent();
        return (parent == null ? Path.of(".") : parent).resolve("pairing-key.hex");
    }

    static void writeCsrHex(Path path, byte[] pub) throws IOException {
        Path parent = path.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Files.writeString(path, SeBytes.toHex(pub) + "\n");
    }

    static void writePairingBlobHex(Path path, byte[] blob) throws IOException {
        Objects.requireNonNull(blob, "blob");
        if (blob.length != SeConstants.PAIRING_WRAP_BLOB_LEN) {
            throw new IOException("pairing blob length");
        }
        Path parent = path.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        byte[] bytes = (SeBytes.toHex(blob) + "\n").getBytes(StandardCharsets.US_ASCII);
        Files.deleteIfExists(path);
        try (OutputStream out = Channels.newOutputStream(Files.newByteChannel(path,
                EnumSet.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE),
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))))) {
            out.write(bytes);
        } catch (UnsupportedOperationException ignored) {
            Files.write(path, bytes);
            try {
                Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));
            } catch (UnsupportedOperationException ignoredAgain) {
                // Non-POSIX file systems keep the process default.
            }
        }
    }

    static byte[] readPairingBlobHex(Path path) throws IOException {
        String hex = Files.readString(path).strip();
        byte[] blob;
        try {
            blob = SeBytes.fromHex(hex);
        } catch (IllegalArgumentException e) {
            throw new IOException("pairing-key.hex", e);
        }
        if (blob.length != SeConstants.PAIRING_WRAP_BLOB_LEN) {
            throw new IOException("pairing-key.hex must be a PAIRING EXPORT blob");
        }
        return blob;
    }

    static void deletePairingBlob(Path path) throws IOException {
        Files.deleteIfExists(path);
    }

    private static final class FileCerts implements Certs {
        @Override
        public byte[] signLab(Path clientCaP12, String clientCaP12Password, byte[] csrPub, String deviceCn)
                throws Exception {
            return SoftwareLeaf.signRawMlDsa65Leaf(
                    clientCaP12, clientCaP12Password, csrPub, deviceCn).getEncoded();
        }

        @Override
        public void writePem(byte[] certDer, Path path) throws Exception {
            if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
                Security.addProvider(new BouncyCastleProvider());
            }
            CertificateFactory cf = CertificateFactory.getInstance(
                    "X.509", BouncyCastleProvider.PROVIDER_NAME);
            X509Certificate cert = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(certDer));
            SoftwareLeaf.writeCertPem(cert, path);
        }

        @Override
        public void writeCsrHex(Path path, byte[] pub) throws IOException {
            ChipInit.writeCsrHex(path, pub);
        }

        @Override
        public void writePairingBlobHex(Path path, byte[] blob) throws IOException {
            ChipInit.writePairingBlobHex(path, blob);
        }

        @Override
        public byte[] readPairingBlobHex(Path path) throws IOException {
            return ChipInit.readPairingBlobHex(path);
        }

        @Override
        public void deletePairingBlob(Path path) throws IOException {
            ChipInit.deletePairingBlob(path);
        }

        @Override
        public boolean isRegularFile(Path path) {
            return path != null && Files.isRegularFile(path);
        }
    }
}







