package fel.cvut.unit.utimaco;

import fel.cvut.utimaco.HsmAesGcm;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Alias binding for {@link HsmAesGcm} that does not need a CryptoServer.
 * A second AES key is real key material; the blob would open under that key,
 * and decrypt must refuse it before any HSM call.
 */
@Tag("unit")
class HsmAesGcmAliasTest {

    @Test
    void blobNamingASecondAesKeyIsRejected() throws Exception {
        byte[] raw = new byte[HsmAesGcm.AES_KEY_BITS / 8];
        new SecureRandom().nextBytes(raw);
        SecretKey otherKey = new SecretKeySpec(raw, "AES");
        byte[] iv = new byte[HsmAesGcm.GCM_IV_LENGTH];
        new SecureRandom().nextBytes(iv);
        byte[] plain = "opens-under-the-other-key".getBytes(StandardCharsets.UTF_8);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, otherKey, new GCMParameterSpec(HsmAesGcm.GCM_TAG_BITS, iv));
        byte[] ciphertext = cipher.doFinal(plain);

        String otherAlias = "second-real-aes";
        HsmAesGcm hsm = new HsmAesGcm(HsmAesGcm.KEY_ALIAS);
        HsmAesGcm.SealedBlob blob = new HsmAesGcm.SealedBlob(
                ciphertext, iv, HsmAesGcm.GCM_TAG_BITS, otherAlias);

        IllegalArgumentException thrown = assertThrows(IllegalArgumentException.class, () -> hsm.decrypt(blob));
        assertTrue(thrown.getMessage().contains(otherAlias));
        assertTrue(thrown.getMessage().contains(HsmAesGcm.KEY_ALIAS));

        cipher.init(Cipher.DECRYPT_MODE, otherKey, new GCMParameterSpec(HsmAesGcm.GCM_TAG_BITS, iv));
        assertArrayEquals(plain, cipher.doFinal(ciphertext));
    }

    @Test
    void provisionSharedKeyRefusesOverwrite() {
        assertThrows(IllegalArgumentException.class, () -> new HsmAesGcm().provisionSharedKey(true));
    }
}
