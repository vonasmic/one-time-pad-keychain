package fel.cvut.hwflow;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * One real {@code Node} JVM started through {@code scripts/java.sh node}.
 * Operator SELECT / CONFIRM is this process's stdin.
 */
public final class SaeProcess implements AutoCloseable {

    private static final Pattern MENU_LINE = Pattern.compile("^(\\d+)\\)\\s+(.*)$");
    private static final String BUSY = "Another operation for this device pair is in progress";

    private final String saeId;
    private final Path envFile;
    private final Path dbFile;
    private final Path log;
    private final int rmiPort;
    private Proc proc;
    private Thread reader;
    private final BlockingQueue<String> lines = new LinkedBlockingQueue<>();
    private final StringBuilder transcript = new StringBuilder();
    private BufferedWriter stdin;

    SaeProcess(String saeId, Path envFile, Path dbFile, Path log, int rmiPort) {
        this.saeId = saeId;
        this.envFile = envFile;
        this.dbFile = dbFile;
        this.log = log;
        this.rmiPort = rmiPort;
    }

    String saeId() {
        return saeId;
    }

    Path dbFile() {
        return dbFile;
    }

    SaeDb db() {
        return new SaeDb(dbFile);
    }

    String transcript() {
        synchronized (transcript) {
            return transcript.toString();
        }
    }

    void start() throws Exception {
        stop();
        lines.clear();
        proc = Proc.startPiped(HwFlowSupport.javaApps(), log, Map.of(),
                "bash", HwFlowSupport.scripts().resolve("java.sh").toString(),
                "node", envFile.toAbsolutePath().toString());
        stdin = new BufferedWriter(new OutputStreamWriter(proc.process.getOutputStream(), StandardCharsets.UTF_8));
        reader = new Thread(this::pump, "sae-" + saeId + "-out");
        reader.setDaemon(true);
        reader.start();
        Instant deadline = Instant.now().plusSeconds(180);
        while (Instant.now().isBefore(deadline)) {
            if (proc == null || !proc.alive()) {
                throw new IOException(saeId + " exited during startup\n" + transcript() + dbLogTail());
            }
            if (rmiUp()) {
                return;
            }
            Thread.sleep(100);
        }
        throw new IOException(saeId + " did not start RMI on " + rmiPort + "\n" + transcript() + dbLogTail());
    }

    void setUsb(String cdcPath) throws Exception {
        rewriteUsb(cdcPath);
        start();
    }

    /**
     * Drive one provision: pick {@code peerSaeId} and the client whose menu label contains
     * {@code peerHint} (nickname or hash). Confirms generate / delete as needed.
     */
    ProvisionResult provision(String peerSaeId, String peerHint, Duration timeout) throws Exception {
        InstantWait wait = new InstantWait(timeout);
        boolean answeredSae = false;
        boolean answeredClient = false;
        List<String> saeMenu = new ArrayList<>();
        List<String> clientMenu = new ArrayList<>();
        boolean inSaeMenu = false;
        boolean inClientMenu = false;
        String lastPrompt = "";
        while (wait.remainingMs() > 0) {
            String line = lines.poll(Math.min(500, wait.remainingMs()), TimeUnit.MILLISECONDS);
            if (line == null) {
                if (proc != null && !proc.alive()) {
                    return ProvisionResult.failed("SAE process exited\n" + transcript());
                }
                continue;
            }
            if (line.contains("Select target SAE:")) {
                inSaeMenu = true;
                inClientMenu = false;
                saeMenu.clear();
                continue;
            }
            if (line.contains("Select target client:")) {
                inClientMenu = true;
                inSaeMenu = false;
                clientMenu.clear();
                continue;
            }
            if (inSaeMenu) {
                Matcher m = MENU_LINE.matcher(line.strip());
                if (m.matches()) {
                    saeMenu.add(m.group(2));
                    continue;
                }
                if (line.contains("Enter SAE number:")) {
                    reply(Integer.toString(indexOfSae(saeMenu, peerSaeId)));
                    answeredSae = true;
                    inSaeMenu = false;
                    continue;
                }
            }
            if (inClientMenu) {
                Matcher m = MENU_LINE.matcher(line.strip());
                if (m.matches()) {
                    clientMenu.add(m.group(2));
                    continue;
                }
                if (line.contains("Enter client number:")) {
                    reply(Integer.toString(indexOfClient(clientMenu, peerHint)));
                    answeredClient = true;
                    inClientMenu = false;
                    continue;
                }
            }
            if (!line.isBlank() && !line.contains("[y/n]")) {
                lastPrompt = line;
            }
            if (line.contains("[y/n]")) {
                reply(yesNoAnswer(lastPrompt));
                continue;
            }
            if (line.contains("Share successful.")) {
                waitForAnotherPrompt(wait);
                reply("n");
                return ProvisionResult.ok();
            }
            if (line.contains(BUSY)) {
                waitForAnotherPrompt(wait);
                reply("n");
                return ProvisionResult.failed(BUSY + "\n" + transcript());
            }
            if (line.contains("USB provision session ended")
                    || line.contains("Share not consistent")
                    || line.contains("No keys were sent")) {
                waitForAnotherPrompt(wait);
                reply("n");
                return ProvisionResult.failed(line + "\n" + transcript());
            }
        }
        return ProvisionResult.failed("provision timed out (sae answered=" + answeredSae
                + " client answered=" + answeredClient + ")\n" + transcript());
    }

    private void waitForAnotherPrompt(InstantWait wait) throws InterruptedException {
        boolean sawAnother = false;
        while (wait.remainingMs() > 0) {
            String line = lines.poll(Math.min(500, wait.remainingMs()), TimeUnit.MILLISECONDS);
            if (line == null) {
                continue;
            }
            if (line.contains("Provision another device?")) {
                sawAnother = true;
            }
            if (sawAnother && line.contains("[y/n]")) {
                return;
            }
        }
    }

    private static String yesNoAnswer(String prompt) {
        if (prompt.toLowerCase(Locale.ROOT).contains("provision another device?")) {
            return "n";
        }
        return "y";
    }

    private static int indexOfSae(List<String> menu, String saeId) throws IOException {
        for (int i = 0; i < menu.size(); i++) {
            if (menu.get(i).contains(saeId)) {
                return i + 1;
            }
        }
        throw new IOException("SAE " + saeId + " not in menu " + menu);
    }

    private static int indexOfClient(List<String> menu, String hint) throws IOException {
        String needle = hint.toLowerCase(Locale.ROOT);
        for (int i = 0; i < menu.size(); i++) {
            if (menu.get(i).toLowerCase(Locale.ROOT).contains(needle)) {
                return i + 1;
            }
        }
        if (menu.size() == 1) {
            return 1;
        }
        throw new IOException("client " + hint + " not in menu " + menu);
    }

    private void reply(String text) throws IOException {
        stdin.write(text);
        stdin.newLine();
        stdin.flush();
    }

    private void pump() {
        try (var in = new InputStreamReader(proc.process.getInputStream(), StandardCharsets.UTF_8);
             var logWriter = Files.newBufferedWriter(log, StandardCharsets.UTF_8)) {
            StringBuilder buf = new StringBuilder();
            int ch;
            while ((ch = in.read()) != -1) {
                if (ch == '\r') {
                    continue;
                }
                if (ch == '\n') {
                    emit(buf, logWriter);
                    continue;
                }
                buf.append((char) ch);
                if (promptWaiting(buf)) {
                    emit(buf, logWriter);
                }
            }
            if (!buf.isEmpty()) {
                emit(buf, logWriter);
            }
        } catch (IOException ignored) {
            // process closed
        }
    }

    private static boolean promptWaiting(StringBuilder buf) {
        String text = buf.toString();
        return text.endsWith("Enter SAE number: ")
                || text.endsWith("Enter client number: ")
                || text.endsWith("[y/n] ");
    }

    private void emit(StringBuilder buf, java.io.BufferedWriter logWriter) throws IOException {
        String line = buf.toString();
        buf.setLength(0);
        lines.add(line);
        synchronized (transcript) {
            transcript.append(line).append('\n');
        }
        logWriter.write(line);
        logWriter.newLine();
        logWriter.flush();
    }

    private String dbLogTail() {
        try {
            return db().logTail();
        } catch (Exception e) {
            return "";
        }
    }

    private boolean rmiUp() {
        if (proc == null || !proc.alive()) {
            return false;
        }
        if (transcript().contains(" started")) {
            return true;
        }
        try (java.net.Socket socket = new java.net.Socket()) {
            socket.connect(new java.net.InetSocketAddress("127.0.0.1", rmiPort), 200);
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    void rewriteUsb(String cdcPath) throws IOException {
        List<String> out = new ArrayList<>();
        boolean replaced = false;
        for (String line : Files.readAllLines(envFile)) {
            if (line.startsWith("USB_SERIAL_PORT=")) {
                out.add("USB_SERIAL_PORT=" + cdcPath);
                replaced = true;
            } else {
                out.add(line);
            }
        }
        if (!replaced) {
            out.add("USB_SERIAL_PORT=" + cdcPath);
        }
        Files.write(envFile, out);
    }

    void stop() {
        if (stdin != null) {
            try {
                stdin.close();
            } catch (IOException ignored) {
                // closing
            }
            stdin = null;
        }
        if (proc != null) {
            proc.close();
            proc = null;
        }
        if (reader != null) {
            reader.interrupt();
            reader = null;
        }
    }

    @Override
    public void close() {
        stop();
    }

    public record ProvisionResult(boolean success, String detail) {
        static ProvisionResult ok() {
            return new ProvisionResult(true, "");
        }

        static ProvisionResult failed(String detail) {
            return new ProvisionResult(false, detail);
        }
    }

    private static final class InstantWait {
        private final long deadlineNanos;

        InstantWait(Duration timeout) {
            this.deadlineNanos = System.nanoTime() + timeout.toNanos();
        }

        long remainingMs() {
            return Math.max(0, TimeUnit.NANOSECONDS.toMillis(deadlineNanos - System.nanoTime()));
        }
    }
}
