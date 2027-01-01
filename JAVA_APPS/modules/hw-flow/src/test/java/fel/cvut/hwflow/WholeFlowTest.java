package fel.cvut.hwflow;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Enroll two tokens with INIT LAB, peer them, provision on SAE 1 then SAE 2, encrypt on A, decrypt on B.
 * INIT LAB does not pair and does not burn factory SH0. INIT PROD / PAIRING are not used.
 * Flag unset: both tokens are {@code se_host}. Flag set: token B is the board, and a missing board fails.
 */
@Tag("system")
@Timeout(1_200)
class WholeFlowTest {

    @TempDir
    Path work;

    @Test
    void enrollProvisionEncryptDecrypt() throws Exception {
        HwFlowSupport.assumeEnabled();
        try (HwCluster cluster = new HwCluster(work)) {
            cluster.start(HwFlowSupport.hwPort());
            cluster.enrollAndPair();

            SaeProcess.ProvisionResult origin = cluster.provision(0, 0, "sae-2", "bob");
            assertTrue(origin.success(), origin.detail());
            SaeProcess.ProvisionResult peer = cluster.provision(1, 1, "sae-1", "alice");
            assertTrue(peer.success(), peer.detail());

            String message = "hw-flow whole flow";
            byte[] cipher = cluster.session(0).encrypt(HwFlowSupport.pin(), message);
            byte[] plain = cluster.session(1).decrypt(HwFlowSupport.pin(), cipher);
            cluster.closeSessions();

            assertArrayEquals(message.getBytes(StandardCharsets.UTF_8), plain);
            assertTrue(cluster.sae(0).db().isEmpty(), "origin SAE temp DB still has a share");
            assertTrue(cluster.sae(1).db().isEmpty(), "peer SAE temp DB still has a share");
        }
    }
}
