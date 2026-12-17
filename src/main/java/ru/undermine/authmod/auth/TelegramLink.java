package ru.undermine.authmod.auth;

import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.annotation.Nullable;

/**
 * Helpers for the Telegram deep link returned by the API.
 *
 * <p>The API returns {@code https://t.me/<bot>?start=link_<token>}. The GUI can open the
 * Telegram application through {@code tg://} and can copy a short manual command.
 */
public final class TelegramLink {
    private static final Set<String> ALLOWED_HOSTS = Set.of(
            "t.me", "www.t.me", "telegram.me", "www.telegram.me", "telegram.dog", "www.telegram.dog");
    private static final Pattern BOT_PATH = Pattern.compile("^/([A-Za-z0-9_]{3,64})/?$");

    private TelegramLink() {
    }

    @Nullable
    public static String startPayload(@Nullable String botLink) {
        URI uri = parseTelegramUri(botLink);
        if (uri == null) {
            return null;
        }

        try {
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
                String decoded = URLDecoder.decode(value, StandardCharsets.UTF_8);
                if (!isSafePayload(decoded)) {
                    return null;
                }
                return decoded;
            }
        } catch (RuntimeException ignored) {
            // Invalid link: the caller shows a localized error.
        }
        return null;
    }

    @Nullable
    public static String appLink(@Nullable String botLink) {
        URI uri = parseTelegramUri(botLink);
        if (uri == null) {
            return null;
        }

        String botName = botNameFromUri(uri);
        if (botName == null) {
            return null;
        }
        String payload = startPayload(botLink);
        return payload == null || payload.isBlank()
                ? "tg://resolve?domain=" + botName
                : "tg://resolve?domain=" + botName + "&start="
                        + URLEncoder.encode(payload, StandardCharsets.UTF_8).replace("+", "%20");
    }

    @Nullable
    public static String manualCommand(@Nullable String botLink) {
        String payload = startPayload(botLink);
        return payload == null || payload.isBlank() ? null : "/start " + payload;
    }

    public static String botName(@Nullable String botLink) {
        URI uri = parseTelegramUri(botLink);
        if (uri == null) {
            return "";
        }
        String name = botNameFromUri(uri);
        return name == null ? "" : "@" + name;
    }

    /** Returns a validated HTTPS Telegram link, or {@code null} for any other URI. */
    @Nullable
    public static String safeWebLink(@Nullable String botLink) {
        URI uri = parseTelegramUri(botLink);
        return uri == null ? null : uri.toASCIIString();
    }

    @Nullable
    private static URI parseTelegramUri(@Nullable String botLink) {
        if (botLink == null || botLink.isBlank()) {
            return null;
        }
        try {
            URI uri = URI.create(botLink.trim());
            if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getRawUserInfo() != null) {
                return null;
            }
            String host = uri.getHost();
            if (host == null || !ALLOWED_HOSTS.contains(host.toLowerCase(Locale.ROOT))) {
                return null;
            }
            return botNameFromUri(uri) == null ? null : uri;
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    @Nullable
    private static String botNameFromUri(URI uri) {
        String path = uri.getPath();
        if (path == null) {
            return null;
        }
        Matcher matcher = BOT_PATH.matcher(path);
        return matcher.matches() ? matcher.group(1) : null;
    }

    private static boolean isSafePayload(String payload) {
        if (payload == null || payload.isBlank() || payload.length() > 256) {
            return false;
        }
        for (int i = 0; i < payload.length(); i++) {
            char c = payload.charAt(i);
            if (c < 0x20 || c == 0x7f) {
                return false;
            }
        }
        return true;
    }
}
