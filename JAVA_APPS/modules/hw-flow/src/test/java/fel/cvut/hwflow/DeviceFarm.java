package fel.cvut.hwflow;

import fel.cvut.usb.SeUsbLink;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * Simulated tokens via {@code scripts/host.sh}, plus an optional real CDC board.
 * Ports and PTYs stay off the lab defaults (28992/28993, /tmp/ttyACM-se1/se2).
 */
final class DeviceFarm implements AutoCloseable {

    static final int TROPIC_PORT_BASE = 29100;

    public record Token(int index, String cdcPath, boolean hardware) {
    }

    private final Path work;
    private final List<Proc> procs = new ArrayList<>();
    private final List<Token> tokens = new ArrayList<>();

    DeviceFarm(Path work) {
        this.work = work;
    }

    Token token(int index) {
        return tokens.get(index);
    }

    void prepare() throws IOException, InterruptedException {
        Path seHost = HwFlowSupport.repoRoot()
                .resolve("stm32u535-trustzone-usb/host/tropic_model/build/se_host");
        if (!Files.isExecutable(seHost)) {
            runHost("prepare");
        }
        if (!Files.isExecutable(seHost)) {
            throw new IOException("se_host is not built; run scripts/host.sh prepare");
        }
    }

    /**
     * Flag unset: two {@code se_host} tokens, no CDC scan.
     * Flag set: token 0 stays {@code se_host}, token 1 is the board. Missing board fails immediately.
     */
    void start(String hwPort) throws Exception {
        prepare();
        startSim(0);
        if (hwPort != null) {
            tokens.add(new Token(1, resolveHardwarePort(hwPort), true));
        } else {
            startSim(1);
        }
    }

    static String resolveHardwarePort(String hwPort) throws IOException {
        if (SeUsbLink.isAutoPort(hwPort)) {
            List<String> found = SeUsbLink.listKeychainPorts();
            if (found.isEmpty()) {
                throw new IOException("HW_FLOW_HW_PORT is set but no keychain CDC device (0483:5710) is connected");
            }
            if (found.size() > 1) {
                throw new IOException("several keychain CDC devices; set HW_FLOW_HW_PORT to one path: " + found);
            }
            return found.getFirst();
        }
        if (!Files.exists(Path.of(hwPort))) {
            throw new IOException("HW_FLOW_HW_PORT " + hwPort + " is not present; connect the board");
        }
        return hwPort;
    }

    private void startSim(int index) throws Exception {
        int tropic = TROPIC_PORT_BASE + index;
        String tty = "/tmp/hw-flow-tty-" + index;
        Files.deleteIfExists(Path.of(tty));
        Path modelLog = work.resolve("tropic-" + index + ".log");
        Path hostLog = work.resolve("se-host-" + index + ".log");
        procs.add(Proc.start(HwFlowSupport.repoRoot(), modelLog, null,
                "bash", HwFlowSupport.scripts().resolve("host.sh").toString(),
                "model", Integer.toString(tropic)));
        waitUntil(() -> listening(tropic), Duration.ofSeconds(20),
                "model_server did not listen on " + tropic + logTail(modelLog));
        procs.add(Proc.start(HwFlowSupport.repoRoot(), hostLog, null,
                "bash", HwFlowSupport.scripts().resolve("host.sh").toString(),
                "se-host", tty, Integer.toString(tropic)));
        waitUntil(() -> Files.exists(Path.of(tty)), Duration.ofSeconds(20),
                "se_host did not create " + tty + logTail(hostLog));
        tokens.add(new Token(index, tty, false));
    }

    private static void runHost(String arg) throws IOException, InterruptedException {
        Process p = new ProcessBuilder("bash", HwFlowSupport.scripts().resolve("host.sh").toString(), arg)
                .directory(HwFlowSupport.repoRoot().toFile())
                .inheritIO()
                .start();
        if (p.waitFor() != 0) {
            throw new IOException("scripts/host.sh " + arg + " failed");
        }
    }

    private static boolean listening(int port) {
        try (java.net.Socket socket = new java.net.Socket()) {
            socket.connect(new java.net.InetSocketAddress("127.0.0.1", port), 200);
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    static void waitUntil(Check check, Duration timeout, String message) throws Exception {
        Instant deadline = Instant.now().plus(timeout);
        Exception last = null;
        while (Instant.now().isBefore(deadline)) {
            try {
                if (check.ok()) {
                    return;
                }
            } catch (Exception e) {
                last = e;
            }
            Thread.sleep(100);
        }
        throw new IOException(message, last);
    }

    @FunctionalInterface
    interface Check {
        boolean ok() throws Exception;
    }

    static String logTail(Path log) {
        try {
            if (!Files.isRegularFile(log)) {
                return "";
            }
            List<String> lines = Files.readAllLines(log);
            int from = Math.max(0, lines.size() - 20);
            return "\n" + String.join("\n", lines.subList(from, lines.size()));
        } catch (IOException e) {
            return "";
        }
    }

    @Override
    public void close() {
        for (int i = procs.size() - 1; i >= 0; i--) {
            procs.get(i).close();
        }
        procs.clear();
        for (Token token : tokens) {
            if (!token.hardware()) {
                try {
                    Files.deleteIfExists(Path.of(token.cdcPath()));
                } catch (IOException ignored) {
                    // leftover PTY symlink
                }
            }
        }
        tokens.clear();
    }
}
