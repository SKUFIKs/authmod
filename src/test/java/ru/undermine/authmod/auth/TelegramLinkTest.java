package ru.undermine.authmod.auth;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class TelegramLinkTest {
    private static final String BOT_LINK =
            "https://t.me/staging_undermine_bot?start=link_abc123";

    @Test
    void extractsStartPayload() {
        assertEquals("link_abc123", TelegramLink.startPayload(BOT_LINK));
    }

    @Test
    void buildsAppLink() {
        assertEquals(
                "tg://resolve?domain=staging_undermine_bot&start=link_abc123",
                TelegramLink.appLink(BOT_LINK));
    }

    @Test
    void buildsManualCommand() {
        assertEquals("/start link_abc123", TelegramLink.manualCommand(BOT_LINK));
        assertEquals("@staging_undermine_bot", TelegramLink.botName(BOT_LINK));
    }

    @Test
    void rejectsInvalidLinks() {
        assertNull(TelegramLink.startPayload("not a link"));
        assertNull(TelegramLink.appLink("not a link"));
        assertNull(TelegramLink.manualCommand("https://t.me/staging_undermine_bot"));
        assertNull(TelegramLink.appLink("http://t.me/staging_undermine_bot?start=link_abc"));
        assertNull(TelegramLink.appLink("https://evil.example/staging_undermine_bot?start=link_abc"));
        assertNull(TelegramLink.safeWebLink("file:///etc/passwd"));
        assertNull(TelegramLink.safeWebLink("javascript:alert(1)"));
    }

    @Test
    void encodesStartPayloadInAppLink() {
        assertEquals(
                "tg://resolve?domain=staging_undermine_bot&start=a%26b%3Dc",
                TelegramLink.appLink("https://t.me/staging_undermine_bot?start=a%26b%3Dc"));
    }
}
