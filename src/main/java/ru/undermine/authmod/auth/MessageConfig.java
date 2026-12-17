package ru.undermine.authmod.auth;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.IllegalFormatException;
import java.util.Locale;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import net.minecraft.ChatFormatting;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.MutableComponent;
import net.minecraft.network.chat.Style;
import net.minecraft.network.chat.TextColor;
import net.neoforged.fml.loading.FMLPaths;

/**
 * User-editable notifications and colors, stored in {@code config/authmod-messages.json}.
 *
 * <p>Every message can be either:
 * <ul>
 *   <li>empty — use the built-in localized text (en_us/ru_ru), or</li>
 *   <li>a custom string — used literally, with {@link String#format} placeholders (%s).</li>
 * </ul>
 *
 * <p>Colors support {@code #RRGGBB} and Minecraft names ({@code yellow}, {@code red},
 * {@code gold}, {@code green}, ...). The file is reloaded automatically when changed.
 */
public final class MessageConfig {
    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();
    private static final Object LOCK = new Object();
    private static final Path FILE = FMLPaths.CONFIGDIR.get().resolve("authmod-messages.json");

    private static final String[] CLIENT_KEYS = {
            "noServer", "working", "waiting", "registered", "savedReconnect", "failed",
            "usageLog", "usageReg", "passwordMismatch", "passwordPolicy", "tooFast", "saveFailed",
            "errorCredentials", "errorUsernameTaken", "errorDeviceLimit", "errorIpLimit",
            "errorRateLimited", "errorRateLimitedSeconds", "errorWeakPassword", "errorDeviceId",
            "errorNetwork", "errorUnknown",
            "verifyRequired", "verifyUsage", "verifyNoPending", "verifyNoLink", "verifyResent",
            "errorTelegramRequired", "errorInvalidCode", "errorInvalidCodeAttempts", "errorCodeExpired",
            "errorTooManyAttempts", "errorResendCooldown", "errorResendCooldownSeconds",
            "errorTelegramLinked", "errorAccountLinked",
            "joinValidated", "joinValidatedNoExpiry", "chatLoggedIn",
            "noToken", "tokenMalformed", "tokenExpired", "tokenInvalid", "validationUnavailable"
    };

    private static final String[] SERVER_KEYS = {
            "authRequired", "tokenMalformed", "tokenExpired", "tokenInvalid", "tokenMismatch",
            "validationUnavailable", "handshakeFailed", "clientMissingMod",
            "loginReminder", "registerReminder", "actionBarLogin", "actionBarRegister",
            "countdownLogin", "countdownRegister", "blocked", "reminderTime",
            "loginSuccess", "loginFailed", "timeout", "alreadyAuthenticated", "tooFast",
            "sessionLost"
    };

    private static JsonObject root = new JsonObject();
    private static long lastModified = -1L;
    private static long lastSize = -1L;
    private static boolean warned;

    private MessageConfig() {
    }

    public enum Kind {
        INFO, WARNING, ERROR, SUCCESS
    }

    /**
     * Creates the default file once so users can discover every key.
     * Called from the mod constructor (client and dedicated server).
     */
    public static void ensureFile() {
        synchronized (LOCK) {
            try {
                if (Files.isRegularFile(FILE)) {
                    loadLocked(true);
                    return;
                }

                JsonObject defaults = new JsonObject();
                JsonObject colors = new JsonObject();
                colors.addProperty("info", "#FFFF55");
                colors.addProperty("warning", "#FFAA00");
                colors.addProperty("error", "#FF5555");
                colors.addProperty("success", "#55FF55");
                defaults.add("colors", colors);

                JsonObject client = new JsonObject();
                for (String key : CLIENT_KEYS) {
                    client.addProperty(key, "");
                }
                defaults.add("client", client);

                JsonObject server = new JsonObject();
                for (String key : SERVER_KEYS) {
                    server.addProperty(key, "");
                }
                defaults.add("server", server);

                Files.createDirectories(FILE.getParent());
                Files.writeString(FILE, GSON.toJson(defaults), StandardCharsets.UTF_8);
                loadLocked(true);
                AuthLog.LOGGER.info("[auth] Created editable notification config: {}", FILE);
            } catch (IOException | RuntimeException e) {
                AuthLog.LOGGER.warn("[auth] Could not create {}: {}", FILE, e.toString());
            }
        }
    }

    public static Component client(String key, String translationKey, Kind kind, Object... args) {
        return build("client", key, translationKey, kind, args);
    }

    public static Component server(String key, String translationKey, Kind kind, Object... args) {
        return build("server", key, translationKey, kind, args);
    }

    /**
     * A literal API message (e.g. a ban reason) with a configurable color.
     */
    public static Component literal(String text, Kind kind) {
        MutableComponent component = Component.literal(text == null ? "" : text);
        TextColor color = color(kind);
        return component.withStyle(style -> style.withColor(color));
    }

    /**
     * Current color as an RGB integer, for GUI code that cannot use a Component.
     */
    public static int rgb(Kind kind) {
        return color(kind).getValue();
    }

    private static Component build(String section, String key, String translationKey, Kind kind, Object... args) {
        String custom;
        synchronized (LOCK) {
            loadLocked(false);
            custom = customValue(section, key);
        }

        MutableComponent component;
        if (custom == null || custom.isBlank()) {
            component = Component.translatable(translationKey, args);
        } else {
            component = Component.literal(format(custom, args));
        }

        TextColor color = color(kind);
        return component.withStyle(style -> style.withColor(color));
    }

    private static String format(String template, Object... args) {
        if (args == null || args.length == 0) {
            return template;
        }
        try {
            return String.format(Locale.ROOT, template, args);
        } catch (IllegalFormatException e) {
            AuthLog.LOGGER.warn("[auth] Invalid message format '{}': {}", template, e.toString());
            return template;
        }
    }

    private static String customValue(String sectionName, String key) {
        JsonElement section = root.get(sectionName);
        if (section == null || !section.isJsonObject()) {
            return "";
        }
        JsonElement value = section.getAsJsonObject().get(key);
        return value != null && value.isJsonPrimitive() ? value.getAsString() : "";
    }

    private static TextColor color(Kind kind) {
        String name = switch (kind) {
            case INFO -> "info";
            case WARNING -> "warning";
            case ERROR -> "error";
            case SUCCESS -> "success";
        };
        int fallback = switch (kind) {
            case INFO -> 0xFFFF55;
            case WARNING -> 0xFFAA00;
            case ERROR -> 0xFF5555;
            case SUCCESS -> 0x55FF55;
        };

        String spec = "";
        synchronized (LOCK) {
            loadLocked(false);
            JsonElement colors = root.get("colors");
            if (colors != null && colors.isJsonObject()) {
                JsonElement value = colors.getAsJsonObject().get(name);
                if (value != null && value.isJsonPrimitive()) {
                    spec = value.getAsString();
                }
            }
        }
        return parseColor(spec, fallback);
    }

    private static TextColor parseColor(String spec, int fallback) {
        String value = spec == null ? "" : spec.trim();
        if (value.startsWith("#")) {
            value = value.substring(1);
        }
        if (value.matches("(?i)[0-9a-f]{6}")) {
            try {
                return TextColor.fromRgb(Integer.parseInt(value, 16));
            } catch (NumberFormatException ignored) {
                return TextColor.fromRgb(fallback);
            }
        }
        ChatFormatting formatting = ChatFormatting.getByName(value.toLowerCase(Locale.ROOT));
        if (formatting != null && formatting.getColor() != null) {
            return TextColor.fromRgb(formatting.getColor());
        }
        return TextColor.fromRgb(fallback);
    }

    private static void loadLocked(boolean force) {
        try {
            if (!Files.isRegularFile(FILE)) {
                return;
            }
            long modified = Files.getLastModifiedTime(FILE).toMillis();
            long size = Files.size(FILE);
            if (!force && modified == lastModified && size == lastSize) {
                return;
            }

            JsonObject parsed = JsonParser.parseString(Files.readString(FILE, StandardCharsets.UTF_8)).getAsJsonObject();
            root = parsed;
            lastModified = modified;
            lastSize = size;
            warned = false;
        } catch (IOException | RuntimeException e) {
            if (!warned) {
                warned = true;
                AuthLog.LOGGER.warn("[auth] Invalid notification config {}: {}", FILE, e.toString());
            }
        }
    }
}
