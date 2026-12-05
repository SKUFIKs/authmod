package ru.undermine.authmod.auth;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;

import javax.annotation.Nullable;

/**
 * Helpers for the Telegram deep link returned by the API.
 *
 * <p>The API returns {@code https://t.me/<bot>?start=link_<token>}. The GUI can open the
 * Telegram application through {@code tg://} and can copy a short manual command.
 */
public final class TelegramLink {
    private TelegramLink() {
    }

    @Nullable
    public static String startPayload(@Nullable String botLink) {
        if (botLink == null || botLink.isBlank()) {
            return null;
        }

        try {
            URI uri = URI.create(botLink.trim());
            String query = uri.getRawQuery();
            if (query == null || query.isBlank()) {
                return null;
            }

            for (String part : query.split("&")) {
                int separator = part.indexOf('=');
                if (separator <= 0) {
                    continue;
                }
                if (!"start".equalsIgnoreCase(part.substring(0, separator))) {
                    continue;
                }
                String value = part.substring(separator + 1);
                return URLDecoder.decode(value, StandardCharsets.UTF_8);
            }
        } catch (RuntimeException ignored) {
            // Invalid link: the caller shows a localized error.
        }
        return null;
    }

    @Nullable
    public static String appLink(@Nullable String botLink) {
        if (botLink == null || botLink.isBlank()) {
            return null;
        }

        try {
            URI uri = URI.create(botLink.trim());
            String path = uri.getPath();
            String botName = path == null ? "" : path.replace("/", "").trim();
            if (botName.isEmpty()) {
                return null;
            }

            String payload = startPayload(botLink);
            return payload == null || payload.isBlank()
                    ? "tg://resolve?domain=" + botName
                    : "tg://resolve?domain=" + botName + "&start=" + payload;
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    @Nullable
    public static String manualCommand(@Nullable String botLink) {
        String payload = startPayload(botLink);
        return payload == null || payload.isBlank() ? null : "/start " + payload;
    }

    public static String botName(@Nullable String botLink) {
        if (botLink == null || botLink.isBlank()) {
            return "";
        }

        try {
            URI uri = URI.create(botLink.trim());
            String path = uri.getPath();
            String botName = path == null ? "" : path.replace("/", "").trim();
            return botName.isEmpty() ? "" : "@" + botName;
        } catch (RuntimeException ignored) {
            return "";
        }
    }
}
