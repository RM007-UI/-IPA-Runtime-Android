package dev.mina.iparuntime;

import org.junit.Test;
import static org.junit.Assert.*;

public class DyldExportTrieTest {
    @Test public void readsExportedSymbolAddress() {
        byte[] trie = new byte[] {0, 1, 'f', 'o', 'o', 0, 7, 2, 0, 0x20, 0};
        DyldExportTrie.Export value = DyldExportTrie.parse(trie).get("foo");
        assertNotNull(value);
        assertEquals(0x20L, value.address);
        assertFalse(value.reexport);
    }

    @Test public void rejectsInvalidChildOffset() {
        byte[] trie = new byte[] {0, 1, 'x', 0, 0x7f};
        try {
            DyldExportTrie.parse(trie);
            fail("invalid node offsets must be rejected");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("child offset"));
        }
    }
}
