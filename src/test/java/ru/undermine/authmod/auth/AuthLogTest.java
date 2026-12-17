package ru.undermine.authmod.auth;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuthLogTest {
    @Test
    void sanitizesControlCharactersAndBoundsLength() {
        String sanitized = AuthLog.brief("alpha\nbeta\r\u2028gamma", 20);

        assertFalse(sanitized.contains("\n"));
        assertFalse(sanitized.contains("\r"));
        assertFalse(sanitized.contains("\u2028"));
        assertTrue(sanitized.length() <= 21);
        assertEquals("abc…", AuthLog.brief("abcdef", 3));
    }

    @Test
    void blankRequestIdBecomesDash() {
        assertEquals("-", AuthLog.requestId(null));
        assertEquals("-", AuthLog.requestId("   "));
        assertEquals("req-1", AuthLog.requestId("req-1"));
    }
}
