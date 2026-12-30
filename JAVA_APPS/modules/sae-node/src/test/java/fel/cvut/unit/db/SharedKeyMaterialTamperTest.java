package fel.cvut.unit.db;

import fel.cvut.db.*;
import fel.cvut.harness.JceAesGcm;
import fel.cvut.harness.SaeFixtures;
import fel.cvut.harness.SaeSqliteExtension;
import fel.cvut.node.pairlock.PairKey;
import fel.cvut.node.pairlock.PairLockRegistry;
import fel.cvut.node.recordManager.AtomicRecordStateMap;
import fel.cvut.node.recordManager.ClientRecord;
import fel.cvut.node.recordManager.SharedKeyMaterialStore;
import fel.cvut.utimaco.HsmAesGcm;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.api.Tag;

import javax.crypto.AEADBadTagException;
import java.io.IOException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.List;

import static fel.cvut.harness.SaeFixtures.HASH_1;
import static fel.cvut.harness.SaeFixtures.HASH_2;
import static fel.cvut.harness.SaeFixtures.ORIGIN_SAE;
import static fel.cvut.harness.SaeFixtures.PEER_SAE;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Timeout(60)
@Tag("unit")
class SharedKeyMaterialTamperTest {

    @RegisterExtension
    static final SaeSqliteExtension SQLITE = new SaeSqliteExtension();

    private AtomicRecordStateMap stateMap;
    private SharedKeyMaterialStore store;
    private final List<String> payload = List.of("alpha", "beta");

    @BeforeEach
    void setUp() {
        stateMap = SaeFixtures.stateMap(ORIGIN_SAE, SQLITE.origin());
        store = SaeFixtures.keyStore(SQLITE.origin(), JceAesGcm.mockHsm());
    }

    @Test
    void roundTripReturnsOriginalPayload() throws Exception {
        persistRecord();
        assertEquals(payload, store.readPayload(HASH_1, HASH_2).orElseThrow());
    }

    @Test
    void flippedCiphertextIsRejected() throws Exception {
        persistRecord();
        tamperBytes("ciphertext");
        IOException thrown = assertThrows(IOException.class, () -> store.readPayload(HASH_1, HASH_2));
        assertEquals("Failed to read encrypted shared key material", thrown.getMessage());
        assertInstanceOf(AEADBadTagException.class, thrown.getCause());
    }

    @Test
    void flippedIvIsRejected() throws Exception {
        persistRecord();
        tamperBytes("gcm_iv");
        assertThrows(IOException.class, () -> store.readPayload(HASH_1, HASH_2));
    }

    @Test
    void sqlCheckRejectsNon128TagBits() throws Exception {
        persistRecord();
        SQLException rejected = assertThrows(SQLException.class, () -> {
            try (Connection connection = SQLITE.origin().getConnection();
                 PreparedStatement statement = connection.prepareStatement(
                         "UPDATE shared_key_material SET gcm_tag_bits = 96 WHERE client_hash1 = ? AND client_hash2 = ?")) {
                statement.setString(1, HASH_1);
                statement.setString(2, HASH_2);
                statement.executeUpdate();
            }
        });
        assertTrue(rejected.getMessage().contains("CHECK constraint failed"), rejected.getMessage());
        assertEquals(payload, store.readPayload(HASH_1, HASH_2).orElseThrow());
    }

    @Test
    void sealedBlobRejectsWrongTagBitsBeforeDecrypt() {
        HsmAesGcm.SealedBlob blob = new HsmAesGcm.SealedBlob(
                new byte[32],
                new byte[HsmAesGcm.GCM_IV_LENGTH],
                96,
                JceAesGcm.ALIAS
        );
        assertThrows(IllegalArgumentException.class, blob::verify);
    }

    @Test
    void ciphertextCopiedOntoReversedPairIsRejected() throws Exception {
        persistRecord();
        List<String> reversedPayload = List.of("gamma");
        persistRecord(HASH_2, HASH_1, reversedPayload);
        assertEquals(payload, store.readPayload(HASH_1, HASH_2).orElseThrow());
        assertEquals(reversedPayload, store.readPayload(HASH_2, HASH_1).orElseThrow());

        copyCiphertextAndIv(HASH_1, HASH_2, HASH_2, HASH_1);

        assertThrows(IOException.class, () -> store.readPayload(HASH_2, HASH_1));
        assertEquals(payload, store.readPayload(HASH_1, HASH_2).orElseThrow());
    }

    @Test
    void changedCreationDateIsRejected() throws Exception {
        persistRecord();
        shiftCreationDate(HASH_1, HASH_2);
        assertThrows(IOException.class, () -> store.readPayload(HASH_1, HASH_2));
    }

    @Test
    void wrongHsmAliasIsRejected() throws Exception {
        persistRecord();
        try (Connection connection = SQLITE.origin().getConnection();
             PreparedStatement statement = connection.prepareStatement(
                     "UPDATE shared_key_material SET hsm_key_alias = 'other-key' WHERE client_hash1 = ? AND client_hash2 = ?")) {
            statement.setString(1, HASH_1);
            statement.setString(2, HASH_2);
            assertEquals(1, statement.executeUpdate());
        }
        assertThrows(IOException.class, () -> store.readPayload(HASH_1, HASH_2));
    }

    private void persistRecord() throws Exception {
        persistRecord(HASH_1, HASH_2, payload);
    }

    private void persistRecord(String hash1, String hash2, List<String> keyMaterial) throws Exception {
        ClientRecord record = SaeFixtures.record(hash1, hash2, PEER_SAE, keyMaterial);
        String token = PairLockRegistry.newToken();
        assertTrue(stateMap.registry().tryAcquire(PairKey.of(hash1, hash2), PEER_SAE, token));
        store.writeKeysAvailable(record, PEER_SAE, token);
    }

    private void copyCiphertextAndIv(String fromHash1, String fromHash2, String toHash1, String toHash2)
            throws Exception {
        try (Connection connection = SQLITE.origin().getConnection();
             PreparedStatement select = connection.prepareStatement(
                     "SELECT ciphertext, gcm_iv FROM shared_key_material WHERE client_hash1 = ? AND client_hash2 = ?")) {
            select.setString(1, fromHash1);
            select.setString(2, fromHash2);
            byte[] ciphertext;
            byte[] iv;
            try (ResultSet resultSet = select.executeQuery()) {
                assertTrue(resultSet.next());
                ciphertext = resultSet.getBytes(1);
                iv = resultSet.getBytes(2);
            }
            try (PreparedStatement update = connection.prepareStatement("""
                    UPDATE shared_key_material
                    SET ciphertext = ?, gcm_iv = ?
                    WHERE client_hash1 = ? AND client_hash2 = ?
                    """)) {
                update.setBytes(1, ciphertext);
                update.setBytes(2, iv);
                update.setString(3, toHash1);
                update.setString(4, toHash2);
                assertEquals(1, update.executeUpdate());
            }
        }
    }

    private void shiftCreationDate(String hash1, String hash2) throws Exception {
        try (Connection connection = SQLITE.origin().getConnection();
             PreparedStatement select = connection.prepareStatement(
                     "SELECT date_of_creation FROM client_record_state WHERE client_hash1 = ? AND client_hash2 = ?")) {
            select.setString(1, hash1);
            select.setString(2, hash2);
            String shifted;
            try (ResultSet resultSet = select.executeQuery()) {
                assertTrue(resultSet.next());
                shifted = Instant.parse(resultSet.getString(1)).plusSeconds(1).toString();
            }
            try (PreparedStatement update = connection.prepareStatement(
                    "UPDATE client_record_state SET date_of_creation = ? WHERE client_hash1 = ? AND client_hash2 = ?")) {
                update.setString(1, shifted);
                update.setString(2, hash1);
                update.setString(3, hash2);
                assertEquals(1, update.executeUpdate());
            }
        }
    }

    private void tamperBytes(String column) throws Exception {
        try (Connection connection = SQLITE.origin().getConnection();
             PreparedStatement select = connection.prepareStatement(
                     "SELECT " + column + " FROM shared_key_material WHERE client_hash1 = ? AND client_hash2 = ?")) {
            select.setString(1, HASH_1);
            select.setString(2, HASH_2);
            try (ResultSet resultSet = select.executeQuery()) {
                assertTrue(resultSet.next());
                byte[] original = resultSet.getBytes(1);
                byte[] tampered = JceAesGcm.flipByte(original, 0);
                try (PreparedStatement update = connection.prepareStatement(
                        "UPDATE shared_key_material SET " + column + " = ? WHERE client_hash1 = ? AND client_hash2 = ?")) {
                    update.setBytes(1, tampered);
                    update.setString(2, HASH_1);
                    update.setString(3, HASH_2);
                    assertEquals(1, update.executeUpdate());
                }
            }
        }
    }
}
