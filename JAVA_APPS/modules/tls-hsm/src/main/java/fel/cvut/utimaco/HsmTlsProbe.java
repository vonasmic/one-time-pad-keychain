package fel.cvut.utimaco;

import fel.cvut.tls.HsmNodeTls;
import fel.cvut.tls.SoftwareTls;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

/**
 * Loopback PQC TLS handshake probe: JCE installed, PQMI sign on ephemeral CXI per call.
 * {@code --name NAME} selects the node identity (the {@code name} field of the SAE directory;
 * default {@code Alice}).
 */
public final class HsmTlsProbe {

    private HsmTlsProbe() {
    }

    public static void main(String[] args) throws Exception {
        String nodeId = argValue(args, "--name", "Alice");
        System.out.println("[probe] ephemeral CXI per PQMI op");

        try (Pqmi pqmi = Pqmi.fromEnvironment()) {
            SSLContext ctx = HsmNodeTls.createContextForNode(pqmi, nodeId);
            SSLServerSocket server = (SSLServerSocket) ctx.getServerSocketFactory().createServerSocket(0);
            int port = server.getLocalPort();
            server.setNeedClientAuth(false);
            server.setSSLParameters(SoftwareTls.parameters(SoftwareTls.TlsProfile.PURE_PQC));

            CompletableFuture<String> serverDone = CompletableFuture.supplyAsync(() -> {
                try (SSLServerSocket ss = server; SSLSocket peer = (SSLSocket) ss.accept()) {
                    peer.setSSLParameters(SoftwareTls.parameters(SoftwareTls.TlsProfile.PURE_PQC));
                    peer.startHandshake();
                    return peer.getSession().getCipherSuite();
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            });

            try (SSLSocket client = (SSLSocket) ctx.getSocketFactory().createSocket("127.0.0.1", port)) {
                client.setSSLParameters(SoftwareTls.parameters(SoftwareTls.TlsProfile.PURE_PQC));
                client.startHandshake();
                System.out.println("[probe] client handshake OK: " + client.getSession().getCipherSuite());
            }

            System.out.println("[probe] server handshake OK: " + serverDone.get(60, TimeUnit.SECONDS));
            System.out.println("[probe] PASS");
        }
    }

    private static String argValue(String[] args, String flag, String fallback) {
        for (int i = 0; i + 1 < args.length; i++) {
            if (args[i].equals(flag)) {
                return args[i + 1];
            }
        }
        return fallback;
    }
}
