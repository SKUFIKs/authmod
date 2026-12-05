package ru.undermine.authmod.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.google.gson.JsonObject;
import org.junit.jupiter.api.Test;

class ChatReportPayloadTest {
    @Test
    void buildsPayloadWithUuid() {
        JsonObject payload = ChatReportPayload.build(
                7L,
                "11111111-1111-1111-1111-111111111111",
                "Steve",
                "hello",
                1_800_000_000_000L);

        assertEquals(7L, payload.get("serverId").getAsLong());
        assertEquals("11111111-1111-1111-1111-111111111111",
                payload.get("playerUuid").getAsString());
        assertEquals("Steve", payload.get("playerName").getAsString());
        assertEquals("hello", payload.get("message").getAsString());
        assertEquals(1_800_000_000_000L, payload.get("sentAt").getAsLong());
    }

    @Test
    void omitsBlankUuid() {
        JsonObject payload = ChatReportPayload.build(1L, "", "Alex", "hi", 42L);

        assertFalse(payload.has("playerUuid"));
        assertTrue(payload.has("message"));
    }
}
