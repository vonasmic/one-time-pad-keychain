package fel.cvut.qkd;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

public final class KeyItems {

    private KeyItems() {
    }

    public static List<String> extractKeyIds(List<KeyItem> keys) {
        if (keys == null || keys.isEmpty()) {
            throw new IllegalStateException("QKD API returned no keys.");
        }
        List<String> keyIds = new ArrayList<>(keys.size());
        for (KeyItem key : keys) {
            if (key == null || key.key_ID == null || key.key_ID.isBlank()) {
                throw new IllegalStateException("QKD API returned key without key_ID.");
            }
            keyIds.add(key.key_ID);
        }
        return List.copyOf(keyIds);
    }

    public static List<String> extractKeyMaterial(List<KeyItem> keys) {
        if (keys == null || keys.isEmpty()) {
            throw new IllegalStateException("QKD API returned no key material.");
        }
        List<String> keyMaterial = new ArrayList<>(keys.size());
        for (KeyItem key : keys) {
            if (key == null || key.key_ID == null || key.key_ID.isBlank()) {
                throw new IllegalStateException("QKD API returned key without key_ID.");
            }
            if (key.key == null || key.key.isBlank()) {
                throw new IllegalStateException("QKD API returned key without key material.");
            }
            keyMaterial.add(key.key);
        }
        return List.copyOf(keyMaterial);
    }

    public static List<KeyItem> extractKeys(KeyContainer keyContainer) {
        if (keyContainer == null || keyContainer.keys == null || keyContainer.keys.isEmpty()) {
            throw new IllegalStateException("QKD API returned no key material.");
        }
        return List.copyOf(keyContainer.keys);
    }

    /**
     * Aligns a {@code dec_keys} batch to the ids that were requested.
     * The result is in request order. A blank id, blank key material, duplicate id
     * (in the request or the response), missing id, extra id, or count mismatch
     * fails the whole batch with HTTP status 400.
     */
    public static List<KeyItem> reconcileDecKeysToRequest(List<String> requestedIds, List<KeyItem> returned)
            throws Qkd014ClientException {
        if (requestedIds == null) {
            throw badDecKeys("dec_keys request has no key IDs");
        }
        Set<String> seenRequested = new HashSet<>();
        for (String requestedId : requestedIds) {
            if (requestedId == null || requestedId.isBlank()) {
                throw badDecKeys("dec_keys request contained a blank key_ID");
            }
            if (!seenRequested.add(requestedId)) {
                throw badDecKeys("dec_keys request contained duplicate key_ID: " + requestedId);
            }
        }
        if (returned == null) {
            throw badDecKeys("dec_keys response key count does not match requested count " + requestedIds.size());
        }

        Map<String, KeyItem> byId = new LinkedHashMap<>();
        for (KeyItem item : returned) {
            if (item == null || item.key_ID == null || item.key_ID.isBlank()) {
                throw badDecKeys("dec_keys response contained a key without key_ID");
            }
            if (item.key == null || item.key.isBlank()) {
                throw badDecKeys("dec_keys response contained a key without key material");
            }
            if (byId.put(item.key_ID, item) != null) {
                throw badDecKeys("dec_keys response contained duplicate key_ID: " + item.key_ID);
            }
        }

        List<KeyItem> ordered = new ArrayList<>(requestedIds.size());
        for (String requestedId : requestedIds) {
            KeyItem item = byId.remove(requestedId);
            if (item == null) {
                throw badDecKeys("dec_keys response missing requested key_ID: " + requestedId);
            }
            ordered.add(item);
        }
        if (!byId.isEmpty()) {
            throw badDecKeys("dec_keys response contained unexpected key_ID: " + byId.keySet().iterator().next());
        }
        if (returned.size() != requestedIds.size() || ordered.size() != requestedIds.size()) {
            throw badDecKeys("dec_keys response key count " + returned.size()
                    + " does not match requested count " + requestedIds.size());
        }
        return List.copyOf(ordered);
    }

    private static Qkd014ClientException badDecKeys(String message) {
        return new Qkd014ClientException(message, 400, null);
    }
}
