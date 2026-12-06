package fel.cvut.node.recordManager;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * Plaintext sealed for one {@code shared_key_material} row. Layout is a version byte
 * ({@value #VERSION}) followed by four big-endian 32-bit length-prefixed fields, in stored
 * hash order: UTF-8 {@code client_hash1}, UTF-8 {@code client_hash2}, the UTF-8
 * {@code date_of_creation} string, and the payload JSON bytes.
 */
final class SharedKeyMaterialBinding {

    static final byte VERSION = 1;

    private static final int LENGTH_BYTES = 4;

    private SharedKeyMaterialBinding() {
    }

    record Bound(String clientHash1, String clientHash2, String dateOfCreation, byte[] payloadJson) {
        Bound {
            Objects.requireNonNull(clientHash1, "clientHash1 must not be null");
            Objects.requireNonNull(clientHash2, "clientHash2 must not be null");
            Objects.requireNonNull(dateOfCreation, "dateOfCreation must not be null");
            Objects.requireNonNull(payloadJson, "payloadJson must not be null");
        }

        boolean binds(String hash1, String hash2, String created) {
            return clientHash1.equals(hash1)
                    && clientHash2.equals(hash2)
                    && dateOfCreation.equals(created);
        }
    }

    static byte[] encode(String clientHash1, String clientHash2, String dateOfCreation, byte[] payloadJson) {
        byte[] hash1 = utf8(clientHash1);
        byte[] hash2 = utf8(clientHash2);
        byte[] created = utf8(dateOfCreation);
        byte[] payload = Objects.requireNonNull(payloadJson, "payloadJson must not be null");
        int size = Math.addExact(1, Math.addExact(
                Math.addExact(fieldSize(hash1), fieldSize(hash2)),
                Math.addExact(fieldSize(created), fieldSize(payload))));
        ByteBuffer buffer = ByteBuffer.allocate(size);
        buffer.put(VERSION);
        putField(buffer, hash1);
        putField(buffer, hash2);
        putField(buffer, created);
        putField(buffer, payload);
        return buffer.array();
    }

    static Bound decode(byte[] plaintext) {
        if (plaintext == null || plaintext.length == 0 || plaintext[0] != VERSION) {
            throw new IllegalArgumentException("Unsupported shared key material binding");
        }
        ByteBuffer buffer = ByteBuffer.wrap(plaintext);
        buffer.get();
        Bound bound = new Bound(
                decodeUtf8(readField(buffer)),
                decodeUtf8(readField(buffer)),
                decodeUtf8(readField(buffer)),
                readField(buffer));
        if (buffer.hasRemaining()) {
            throw new IllegalArgumentException("Trailing bytes in shared key material binding");
        }
        return bound;
    }

    private static byte[] utf8(String value) {
        return Objects.requireNonNull(value, "value must not be null").getBytes(StandardCharsets.UTF_8);
    }

    private static int fieldSize(byte[] field) {
        return Math.addExact(LENGTH_BYTES, field.length);
    }

    private static void putField(ByteBuffer buffer, byte[] field) {
        buffer.putInt(field.length);
        buffer.put(field);
    }

    private static byte[] readField(ByteBuffer buffer) {
        if (buffer.remaining() < LENGTH_BYTES) {
            throw new IllegalArgumentException("Truncated shared key material binding");
        }
        int length = buffer.getInt();
        if (length < 0 || length > buffer.remaining()) {
            throw new IllegalArgumentException("Invalid shared key material field length");
        }
        byte[] field = new byte[length];
        buffer.get(field);
        return field;
    }

    private static String decodeUtf8(byte[] bytes) {
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException ex) {
            throw new IllegalArgumentException("Shared key material field is not UTF-8", ex);
        }
    }
}
