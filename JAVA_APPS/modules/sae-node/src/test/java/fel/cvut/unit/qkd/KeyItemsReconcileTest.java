package fel.cvut.unit.qkd;

import fel.cvut.qkd.KeyItem;
import fel.cvut.qkd.KeyItems;
import fel.cvut.qkd.Qkd014ClientException;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

@Tag("unit")
class KeyItemsReconcileTest {

    @Test
    void reorderedResponseFollowsRequestOrder() throws Exception {
        KeyItem first = key("c", "mat-c");
        KeyItem second = key("a", "mat-a");
        KeyItem third = key("b", "mat-b");

        List<KeyItem> ordered = KeyItems.reconcileDecKeysToRequest(
                List.of("c", "a", "b"),
                List.of(second, third, first));

        assertEquals(List.of("c", "a", "b"), ordered.stream().map(item -> item.key_ID).toList());
        assertEquals(List.of("mat-c", "mat-a", "mat-b"), ordered.stream().map(item -> item.key).toList());
        assertSame(first, ordered.get(0));
        assertSame(second, ordered.get(1));
        assertSame(third, ordered.get(2));
    }

    @Test
    void missingDuplicateExtraAndCountMismatchFailClosed() {
        KeyItem a = key("a", "mat-a");
        KeyItem b = key("b", "mat-b");
        KeyItem c = key("c", "mat-c");

        Qkd014ClientException missing = assertThrows(Qkd014ClientException.class, () ->
                KeyItems.reconcileDecKeysToRequest(List.of("a", "b"), List.of(a)));
        assertEquals(400, missing.getHttpStatusCode());
        assertEquals("dec_keys response missing requested key_ID: b", missing.getMessage());

        Qkd014ClientException duplicate = assertThrows(Qkd014ClientException.class, () ->
                KeyItems.reconcileDecKeysToRequest(List.of("a", "b"), List.of(a, key("a", "other"))));
        assertEquals(400, duplicate.getHttpStatusCode());
        assertEquals("dec_keys response contained duplicate key_ID: a", duplicate.getMessage());

        Qkd014ClientException extra = assertThrows(Qkd014ClientException.class, () ->
                KeyItems.reconcileDecKeysToRequest(List.of("a"), List.of(a, b)));
        assertEquals(400, extra.getHttpStatusCode());
        assertEquals("dec_keys response contained unexpected key_ID: b", extra.getMessage());

        Qkd014ClientException swapped = assertThrows(Qkd014ClientException.class, () ->
                KeyItems.reconcileDecKeysToRequest(List.of("a", "b"), List.of(a, c)));
        assertEquals(400, swapped.getHttpStatusCode());
        assertEquals("dec_keys response missing requested key_ID: b", swapped.getMessage());

        Qkd014ClientException count = assertThrows(Qkd014ClientException.class, () ->
                KeyItems.reconcileDecKeysToRequest(List.of("a", "b"), null));
        assertEquals(400, count.getHttpStatusCode());
        assertEquals("dec_keys response key count does not match requested count 2", count.getMessage());
    }

    @Test
    void blankIdsBlankMaterialAndDuplicateRequestFailClosed() {
        List<KeyItem> blanks = new ArrayList<>();
        blanks.add(null);
        Qkd014ClientException nullItem = assertThrows(Qkd014ClientException.class, () ->
                KeyItems.reconcileDecKeysToRequest(List.of("a"), blanks));
        assertEquals(400, nullItem.getHttpStatusCode());

        Qkd014ClientException blankId = assertThrows(Qkd014ClientException.class, () ->
                KeyItems.reconcileDecKeysToRequest(List.of("a"), List.of(key("  ", "mat-a"))));
        assertEquals(400, blankId.getHttpStatusCode());
        assertEquals("dec_keys response contained a key without key_ID", blankId.getMessage());

        Qkd014ClientException blankMaterial = assertThrows(Qkd014ClientException.class, () ->
                KeyItems.reconcileDecKeysToRequest(List.of("a"), List.of(key("a", " "))));
        assertEquals(400, blankMaterial.getHttpStatusCode());
        assertEquals("dec_keys response contained a key without key material", blankMaterial.getMessage());

        Qkd014ClientException duplicateRequest = assertThrows(Qkd014ClientException.class, () ->
                KeyItems.reconcileDecKeysToRequest(List.of("a", "a"), List.of(key("a", "mat-a"), key("a", "other"))));
        assertEquals(400, duplicateRequest.getHttpStatusCode());
        assertEquals("dec_keys request contained duplicate key_ID: a", duplicateRequest.getMessage());

        List<String> requested = new ArrayList<>();
        requested.add("a");
        requested.add(null);
        Qkd014ClientException nullRequest = assertThrows(Qkd014ClientException.class, () ->
                KeyItems.reconcileDecKeysToRequest(requested, List.of(key("a", "mat-a"))));
        assertEquals(400, nullRequest.getHttpStatusCode());
        assertEquals("dec_keys request contained a blank key_ID", nullRequest.getMessage());
    }

    private static KeyItem key(String id, String material) {
        KeyItem item = new KeyItem();
        item.key_ID = id;
        item.key = material;
        return item;
    }
}
