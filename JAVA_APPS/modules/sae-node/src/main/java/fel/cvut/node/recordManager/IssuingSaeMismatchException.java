package fel.cvut.node.recordManager;

import java.util.Optional;

/**
 * An insert would replace a share row whose {@code issuing_sae_id} is a different SAE.
 * Thrown inside the lease transaction so the upsert rolls back.
 */
public final class IssuingSaeMismatchException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public IssuingSaeMismatchException(String issuingSaeId) {
        super("refusing to overwrite a share issued by SAE " + issuingSaeId);
    }

    /** No-op when the pair has no row, or the row was issued by {@code issuer}. */
    public static void refuseUnlessSameIssuer(
            Optional<AtomicRecordStateMap.RecordMetadata> existing, String issuer) {
        if (existing.isPresent() && !existing.get().issuingSaeId().equals(issuer)) {
            throw new IssuingSaeMismatchException(existing.get().issuingSaeId());
        }
    }
}
