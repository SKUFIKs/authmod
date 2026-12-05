package ru.undermine.authmod.client;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import net.neoforged.fml.loading.FMLPaths;

import ru.undermine.authmod.auth.AuthLog;
import ru.undermine.authmod.auth.GlobalStorage;
import ru.undermine.authmod.auth.SessionStore;

/**
 * Per-user list of account names that have successfully logged in or registered on this
 * machine. Stored outside the instance config directory so every Prism/Minecraft instance
 * sees the same history.
 *
 * <p>It is only a UI hint: the auth API deliberately does not reveal whether an account
 * exists. A fresh client still gets a /reg prompt with a /log fallback.
 */
public final class AccountHints {
    private static final String FILE_NAME = "authmod-accounts.json";
    private static final Set<String> LOGINS = new LinkedHashSet<>();
    private static boolean loaded;

    private AccountHints() {
    }

    public static synchronized boolean hasAccount(String login) {
        if (login == null || login.isBlank()) {
            return false;
        }
        String normalized = login.trim().toLowerCase(Locale.ROOT);

        Optional<SessionStore.Session> session = SessionStore.load();
        if (session.isPresent() && session.get().login() != null
                && session.get().login().trim().equalsIgnoreCase(normalized)) {
            return true;
        }

        ensureLoaded();
        return LOGINS.contains(normalized);
    }

    public static synchronized int count() {
        ensureLoaded();
        return LOGINS.size();
    }

    public static synchronized void remember(String login) {
        if (login == null || login.isBlank()) {
            return;
        }
        ensureLoaded();
        if (LOGINS.add(login.trim().toLowerCase(Locale.ROOT))) {
            save();
            AuthLog.LOGGER.debug("[auth] Remembered account: {} (known accounts on this device: {})",
                    login, LOGINS.size());
        }
    }

    private static void ensureLoaded() {
        if (loaded) {
            return;
        }
        loaded = true;

        Path path = file();
        if (Files.isRegularFile(path)) {
            load(path);
            return;
        }

        // Migrate the old per-instance file once so existing users keep the /log hint.
        Path legacy = FMLPaths.CONFIGDIR.get().resolve(FILE_NAME);
        if (Files.isRegularFile(legacy)) {
            load(legacy);
            AuthLog.LOGGER.info("[auth] Migrated {} account hint(s) from the instance config to {}",
                    LOGINS.size(), path);
            save();
        }
    }

    private static void load(Path path) {
        try {
            JsonObject json = JsonParser.parseString(Files.readString(path, StandardCharsets.UTF_8)).getAsJsonObject();
            if (json.has("logins") && json.get("logins").isJsonArray()) {
                JsonArray logins = json.getAsJsonArray("logins");
                for (JsonElement element : logins) {
                    if (element.isJsonPrimitive()) {
                        String value = element.getAsString();
                        if (!value.isBlank()) {
                            LOGINS.add(value.trim().toLowerCase(Locale.ROOT));
                        }
                    }
                }
            }
        } catch (IOException | RuntimeException e) {
            AuthLog.LOGGER.debug("[auth] Could not read account hints from {}: {}", path, e.toString());
        }
    }

    private static void save() {
        try {
            JsonArray logins = new JsonArray();
            LOGINS.forEach(logins::add);
            JsonObject json = new JsonObject();
            json.add("logins", logins);

            Path path = file();
            Path parent = path.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            Files.writeString(path, json.toString(), StandardCharsets.UTF_8);
        } catch (IOException | RuntimeException e) {
            AuthLog.LOGGER.debug("[auth] Could not save account hints: {}", e.toString());
        }
    }

    private static Path file() {
        return GlobalStorage.file(FILE_NAME);
    }
}
