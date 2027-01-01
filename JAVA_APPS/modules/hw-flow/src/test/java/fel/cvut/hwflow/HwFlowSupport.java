package fel.cvut.hwflow;

import fel.cvut.tls.SoftwareTls;
import org.junit.jupiter.api.Assumptions;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Skip / env gates and paths for the opt-in hw-flow system tests. */
final class HwFlowSupport {

    static final String PIN_ENV = "HW_FLOW_PIN";

    private HwFlowSupport() {
    }

    static void assumeEnabled() {
        Assumptions.assumeTrue("1".equals(System.getenv("HW_FLOW")),
                "set HW_FLOW=1 to run hw-flow system tests");
        Path javaApps = javaApps();
        if (!Files.isRegularFile(javaApps.resolve("env/hsm.env"))) {
            throw new IllegalStateException("missing JAVA_APPS/env/hsm.env");
        }
        if (!Files.isRegularFile(javaApps.resolve("certs/user/user.p12"))
                && !Files.isRegularFile(javaApps.resolve("certs/user/user-cert.pem"))) {
            throw new IllegalStateException("missing owner identity; run CertGenerator first");
        }
        requireEnv(PIN_ENV);
        requireEnv("USERAPP_OWNER_P12_PASSWORD");
        requireEnv("USERAPP_CLIENT_CA_P12_PASSWORD");
        SoftwareTls.certsDir();
    }

    static String hwPort() {
        String port = System.getenv("HW_FLOW_HW_PORT");
        return port == null || port.isBlank() ? null : port.trim();
    }

    static String pin() {
        return requireEnv(PIN_ENV);
    }

    static String ownerPassword() {
        String dedicated = System.getenv("HW_FLOW_OWNER_PASSWORD");
        if (dedicated != null && !dedicated.isBlank()) {
            return dedicated.trim();
        }
        return requireEnv("USERAPP_OWNER_P12_PASSWORD");
    }

    /** Known lab owner passwords for {@code OWNER REPLACE}. Any other password fails the test. */
    static List<String> ownerPasswordCandidates() {
        return List.of("qwertzui", "asdfghjk");
    }

    static Path repoRoot() {
        Path dir = Path.of("").toAbsolutePath().normalize();
        for (Path cursor = dir; cursor != null; cursor = cursor.getParent()) {
            if (Files.isRegularFile(cursor.resolve("scripts/host.sh"))
                    && Files.isDirectory(cursor.resolve("JAVA_APPS"))) {
                return cursor;
            }
        }
        throw new IllegalStateException("cannot find repo root from " + dir);
    }

    static Path javaApps() {
        return repoRoot().resolve("JAVA_APPS");
    }

    static Path scripts() {
        return repoRoot().resolve("scripts");
    }

    static Map<String, String> readEnvFile(Path file) throws IOException {
        Map<String, String> values = new LinkedHashMap<>();
        for (String raw : Files.readAllLines(file)) {
            String line = raw.strip();
            if (line.isEmpty() || line.startsWith("#") || !line.contains("=")) {
                continue;
            }
            int eq = line.indexOf('=');
            values.put(line.substring(0, eq).trim(), line.substring(eq + 1).trim());
        }
        return values;
    }

    static String requireEnv(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) {
            throw new IllegalStateException("required env " + name
                    + " is unset; run scripts/hw-flow.sh or source JAVA_APPS/env/userapp-1.env and set "
                    + PIN_ENV);
        }
        return value.trim();
    }

    static void requireKme() throws IOException {
        Map<String, String> node = readEnvFile(javaApps().resolve("env/node-1.env"));
        String base = node.get("QKD_BASE_URL");
        if (base == null || base.isBlank()) {
            throw new IOException("env/node-1.env has no QKD_BASE_URL");
        }
        URI uri = URI.create(base.trim());
        String host = uri.getHost();
        int port = uri.getPort() > 0 ? uri.getPort() : ("https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80);
        if (host == null) {
            throw new IOException("QKD_BASE_URL has no host: " + base);
        }
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(host, port), 5_000);
        } catch (IOException e) {
            throw new IOException("KME is not reachable at " + host + ":" + port, e);
        }
    }

    static void requireRmiFree(int port) throws IOException {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress("127.0.0.1", port), 200);
        } catch (IOException e) {
            return;
        }
        throw new IOException("RMI port " + port + " is already in use; stop ./run-all.sh first");
    }
}
