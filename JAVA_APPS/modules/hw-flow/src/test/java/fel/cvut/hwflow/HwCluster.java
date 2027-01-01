package fel.cvut.hwflow;

import fel.cvut.se.SeManage;
import fel.cvut.userapp.ChipSession;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Two tokens, two real SAE processes, ChipSession USB owner switch.
 * SAE databases are temporary files; lab {@code JAVA_APPS/data/*.db} is never opened.
 */
final class HwCluster implements AutoCloseable {

    private static final Pattern SAE_BLOCK = Pattern.compile(
            "\"saeId\"\\s*:\\s*\"([^\"]+)\".*?\"port\"\\s*:\\s*(\\d+)", Pattern.DOTALL);
    private static final Duration PROVISION_TIMEOUT = Duration.ofMinutes(15);

    private final Path work;
    private final DeviceFarm devices;
    private final List<SaeProcess> saes = new ArrayList<>();
    private final List<ChipSession> sessions = new ArrayList<>();
    private final Map<String, Integer> ports = new LinkedHashMap<>();

    HwCluster(Path work) throws IOException {
        this.work = work;
        this.devices = new DeviceFarm(work);
        Files.createDirectories(work);
        parseDirectory();
    }

    SaeProcess sae(int index) {
        return saes.get(index);
    }

    ChipSession session(int tokenIndex) throws Exception {
        ChipSession session = sessions.get(tokenIndex);
        session.usb();
        return session;
    }

    void closeSessions() {
        for (ChipSession session : sessions) {
            session.close();
        }
    }

    void start(String hwPort) throws Exception {
        runHsmCheck();
        HwFlowSupport.requireKme();
        devices.start(hwPort);
        sessions.add(new ChipSession(devices.token(0).cdcPath(), certPath(0)));
        sessions.add(new ChipSession(devices.token(1).cdcPath(), certPath(1)));
        saes.add(startSae(1));
        saes.add(startSae(2));
    }

    void enrollAndPair() throws Exception {
        enroll(0);
        enroll(1);
        String hashA = session(0).clientHash();
        String hashB = session(1).clientHash();
        int padA = session(0).tropicPadLen();
        int padB = session(1).tropicPadLen();
        session(0).peerAdd("bob", hashB, padB);
        session(1).peerAdd("alice", hashA, padA);
        closeSessions();
    }

    void enroll(int tokenIndex) throws Exception {
        ChipSession session = session(tokenIndex);
        if (kemProvisioned(session)) {
            resetChip(session, tokenIndex);
        }
        try {
            session.enrollLab(HwFlowSupport.pin(), HwFlowSupport.ownerPassword());
        } catch (IOException e) {
            String message = e.getMessage() == null ? "" : e.getMessage();
            if (!message.contains("already provisioned")) {
                throw e;
            }
            resetChip(session, tokenIndex);
            session.enrollLab(HwFlowSupport.pin(), HwFlowSupport.ownerPassword());
        }
    }

    private static boolean kemProvisioned(ChipSession session) {
        try {
            return session.kemProvisioned();
        } catch (Exception e) {
            return false;
        }
    }

    private static void resetChip(ChipSession session, int tokenIndex) throws Exception {
        IOException last = null;
        for (String password : HwFlowSupport.ownerPasswordCandidates()) {
            var replaced = session.ownerReplace(password, password);
            if (replaced.ok()) {
                session.closeLink();
                return;
            }
            last = new IOException("OWNER REPLACE failed on token " + tokenIndex + ": " + replaced.describe()
                    + "; unknown owner password");
            if (replaced.status() != SeManage.PW_FAIL) {
                throw last;
            }
            session.closeLink();
        }
        throw last != null ? last
                : new IOException("OWNER REPLACE failed on token " + tokenIndex + ": unknown owner password");
    }

    SaeProcess.ProvisionResult provision(int saeIndex, int tokenIndex, String peerSaeId, String peerHint)
            throws Exception {
        closeSessions();
        SaeProcess sae = saes.get(saeIndex);
        sae.setUsb(devices.token(tokenIndex).cdcPath());
        try {
            return sae.provision(peerSaeId, peerHint, PROVISION_TIMEOUT);
        } finally {
            sae.setUsb("none");
        }
    }

    private Path certPath(int tokenIndex) throws IOException {
        Path cert = work.resolve(tokenIndex == 0 ? "client" : "client2").resolve("client-cert.pem");
        Files.createDirectories(cert.getParent());
        return cert;
    }

    private SaeProcess startSae(int number) throws Exception {
        String saeId = "sae-" + number;
        Path db = work.resolve("qkd-" + saeId + ".db");
        Path env = work.resolve("node-" + number + ".env");
        writeNodeEnv(number, db, env);
        migrate(env);
        Integer port = ports.get(saeId);
        if (port == null) {
            throw new IOException("SAE directory has no " + saeId);
        }
        HwFlowSupport.requireRmiFree(port);
        SaeProcess sae = new SaeProcess(saeId, env, db, work.resolve(saeId + ".log"), port);
        sae.start();
        return sae;
    }

    private void writeNodeEnv(int number, Path db, Path env) throws IOException {
        Path source = HwFlowSupport.javaApps().resolve("env/node-" + number + ".env");
        Map<String, String> values = HwFlowSupport.readEnvFile(source);
        values.put("DB_URL", "jdbc:sqlite:" + db.toAbsolutePath());
        values.put("USB_SERIAL_PORT", "none");
        values.put("SAE_NODES_FILE", HwFlowSupport.javaApps().resolve("env/sae-nodes.json").toString());
        values.put("APP_LOG", "TERMINAL");
        StringBuilder out = new StringBuilder();
        values.forEach((k, v) -> out.append(k).append('=').append(v).append('\n'));
        Files.writeString(env, out.toString());
    }

    private void migrate(Path env) throws IOException, InterruptedException {
        Process p = new ProcessBuilder("bash", HwFlowSupport.javaApps().resolve("migrate.sh").toString(),
                env.toAbsolutePath().toString())
                .directory(HwFlowSupport.javaApps().toFile())
                .inheritIO()
                .start();
        if (p.waitFor() != 0) {
            throw new IOException("migrate.sh failed for " + env);
        }
    }

    private void runHsmCheck() throws IOException, InterruptedException {
        Process p = new ProcessBuilder("bash", HwFlowSupport.scripts().resolve("hsm.sh").toString())
                .directory(HwFlowSupport.repoRoot().toFile())
                .inheritIO()
                .start();
        if (p.waitFor() != 0) {
            throw new IOException("HSM is not reachable; start the simulator and retry");
        }
    }

    private void parseDirectory() throws IOException {
        String json = Files.readString(HwFlowSupport.javaApps().resolve("env/sae-nodes.json"));
        Matcher m = SAE_BLOCK.matcher(json);
        while (m.find()) {
            ports.put(m.group(1), Integer.parseInt(m.group(2)));
        }
        if (!ports.containsKey("sae-1") || !ports.containsKey("sae-2")) {
            throw new IOException("env/sae-nodes.json needs sae-1 and sae-2");
        }
    }

    @Override
    public void close() {
        closeSessions();
        for (int i = saes.size() - 1; i >= 0; i--) {
            saes.get(i).close();
        }
        saes.clear();
        devices.close();
    }
}
