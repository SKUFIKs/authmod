package ru.undermine.authmod.auth;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import javax.annotation.Nullable;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ru.undermine.authmod.net.AuthCrypto;

/**
 * Verifies that a server challenge belongs to a known registered Ed25519 key.
 *
 * <p>Sources:
 * <ul>
 *   <li>launcher-provided {@code UNDERMINE_TRUSTED_SERVERS} / selected server env vars;</li>
 *   <li>active keys fetched from {@code GET /api/v1.0/servers/{serverId}/auth-keys}.</li>
 * </ul>
 */
public final class ServerTrustStore {
    public static final String ENV_TRUSTED_SERVERS = "UNDERMINE_TRUSTED_SERVERS";
    public static final String ENV_SELECTED_SERVER_ID = "UNDERMINE_SERVER_ID";
    public static final String ENV_SELECTED_PUBLIC_KEY = "UNDERMINE_SERVER_PUBLIC_KEY";
    public static final String ENV_SELECTED_FINGERPRINT = "UNDERMINE_SERVER_KEY_FINGERPRINT";

    private static final Map<String, List<TrustedKey>> ENV_KEYS = loadEnvironmentKeys();
    private static final Map<String, List<TrustedKey>> FETCHED_KEYS = new HashMap<>();

    private ServerTrustStore() {
    }

    /** A key or pinned fingerprint trusted for one server id. */
    public record TrustedKey(@Nullable byte[] rawPublicKey, String fingerprint) {
        public boolean matches(byte[] candidatePublicKey, String candidateFingerprint) {
            if (rawPublicKey != null && !Arrays.equals(rawPublicKey, candidatePublicKey)) {
                return false;
            }
            return fingerprint.equals(candidateFingerprint);
        }
    }

    public static List<TrustedKey> environmentKeys(String serverId) {
        return ENV_KEYS.getOrDefault(serverId, List.of());
    }

    public static synchronized List<TrustedKey> cachedKeys(String serverId) {
        return FETCHED_KEYS.getOrDefault(serverId, List.of());
    }

    public static synchronized void cacheKeys(String serverId, List<TrustedKey> keys) {
        if (serverId != null && !serverId.isBlank() && keys != null && !keys.isEmpty()) {
            FETCHED_KEYS.put(serverId, List.copyOf(keys));
        }
    }

    public static boolean isValidServerId(@Nullable String serverId) {
        if (serverId == null || !serverId.matches("[1-9][0-9]{0,18}")) {
            return false;
        }
        try {
            return Long.parseLong(serverId) > 0;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    public static List<TrustedKey> parseKeys(@Nullable List<KeyInput> inputs) {
        if (inputs == null || inputs.isEmpty()) {
            return List.of();
        }
        List<TrustedKey> result = new ArrayList<>();
        for (KeyInput input : inputs) {
            TrustedKey key = parseKey(input.publicKey(), input.fingerprint());
            if (key != null) {
                result.add(key);
            }
        }
        return List.copyOf(result);
    }

    @Nullable
    public static TrustedKey parseKey(@Nullable String publicKey, @Nullable String fingerprint) {
        byte[] raw = null;
        String computed = null;
        if (publicKey != null && !publicKey.isBlank()) {
            raw = decodeRawPublicKey(publicKey.trim());
            if (raw == null) {
                return null;
            }
            computed = fingerprint(raw);
        }

        String normalizedFingerprint = null;
        if (fingerprint != null && !fingerprint.isBlank()) {
            normalizedFingerprint = fingerprint.trim().toLowerCase(Locale.ROOT);
            if (!isFingerprint(normalizedFingerprint)) {
                return null;
            }
            if (computed != null && !computed.equals(normalizedFingerprint)) {
                return null;
            }
        }
        if (computed == null && normalizedFingerprint == null) {
            return null;
        }
        return new TrustedKey(raw, computed != null ? computed : normalizedFingerprint);
    }

    public static boolean verifyChallenge(String serverId, byte[] serverPublicKey, byte[] nonce,
                                          byte[] ephemeralPublicKey, byte[] signature,
                                          List<TrustedKey> trustedKeys) {
        if (trustedKeys == null || trustedKeys.isEmpty()
                || !isValidServerId(serverId)
                || serverPublicKey == null || serverPublicKey.length != AuthCrypto.RAW_KEY_LENGTH
                || ephemeralPublicKey == null || ephemeralPublicKey.length != AuthCrypto.RAW_KEY_LENGTH
                || nonce == null || nonce.length != AuthCrypto.NONCE_LENGTH
                || signature == null || signature.length != 64) {
            return false;
        }
        String actualFingerprint = fingerprint(serverPublicKey);
        boolean keyKnown = false;
        for (TrustedKey key : trustedKeys) {
            if (key.matches(serverPublicKey, actualFingerprint)) {
                keyKnown = true;
                break;
            }
        }
        if (!keyKnown) {
            return false;
        }
        try {
            return ServerIdentity.verifyChallenge(
                    serverPublicKey,
                    serverId,
                    nonce,
                    ephemeralPublicKey,
                    signature);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    public static String fingerprint(byte[] rawPublicKey) {
        try {
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(rawPublicKey));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }

    @Nullable
    private static byte[] decodeRawPublicKey(String value) {
        try {
            byte[] decoded;
            if (value.length() == 64 && value.matches("[0-9a-fA-F]{64}")) {
                decoded = HexFormat.of().parseHex(value);
            } else {
                String normalized = value.replace('-', '+').replace('_', '/');
                int remainder = normalized.length() % 4;
                if (remainder == 1) {
                    return null;
                }
                if (remainder > 0) {
                    normalized = normalized + "=".repeat(4 - remainder);
                }
                decoded = Base64.getDecoder().decode(normalized);
            }
            return decoded.length == AuthCrypto.RAW_KEY_LENGTH ? decoded : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static boolean isFingerprint(String value) {
        return value.length() == 64 && value.matches("[0-9a-f]{64}");
    }

    private static Map<String, List<TrustedKey>> loadEnvironmentKeys() {
        Map<String, List<TrustedKey>> result = new HashMap<>();
        String raw = System.getenv(ENV_TRUSTED_SERVERS);
        if (raw != null && !raw.isBlank()) {
            try {
                JsonElement root = JsonParser.parseString(raw);
                if (root.isJsonArray()) {
                    JsonArray array = root.getAsJsonArray();
                    for (JsonElement element : array) {
                        if (!element.isJsonObject()) {
                            continue;
                        }
                        JsonObject object = element.getAsJsonObject();
                        String serverId = stringField(object, "serverId", "id");
                        if (!isValidServerId(serverId)) {
                            continue;
                        }
                        TrustedKey key = parseKey(
                                stringField(object, "serverPublicKey", "publicKey"),
                                stringField(object, "serverKeyFingerprint", "keyFingerprint", "fingerprint"));
                        if (key != null) {
                            result.computeIfAbsent(serverId, ignored -> new ArrayList<>()).add(key);
                        }
                    }
                }
            } catch (RuntimeException e) {
                AuthLog.LOGGER.debug("[auth] Could not parse {}: {}", ENV_TRUSTED_SERVERS, e.toString());
            }
        }

        String selectedId = System.getenv(ENV_SELECTED_SERVER_ID);
        if (isValidServerId(selectedId)) {
            TrustedKey selected = parseKey(
                    System.getenv(ENV_SELECTED_PUBLIC_KEY),
                    System.getenv(ENV_SELECTED_FINGERPRINT));
            if (selected != null) {
                List<TrustedKey> list = result.computeIfAbsent(selectedId, ignored -> new ArrayList<>());
                if (list.stream().noneMatch(key -> key.fingerprint().equals(selected.fingerprint()))) {
                    list.add(selected);
                }
            }
        }

        Map<String, List<TrustedKey>> immutable = new HashMap<>();
        for (Map.Entry<String, List<TrustedKey>> entry : result.entrySet()) {
            immutable.put(entry.getKey(), List.copyOf(entry.getValue()));
        }
        return Collections.unmodifiableMap(immutable);
    }

    @Nullable
    private static String stringField(JsonObject object, String... keys) {
        for (String key : keys) {
            if (object.has(key) && object.get(key).isJsonPrimitive()) {
                String value = object.get(key).getAsString();
                if (value != null && !value.isBlank()) {
                    return value.trim();
                }
            }
        }
        return null;
    }

    public record KeyInput(@Nullable String publicKey, @Nullable String fingerprint) {
    }
}
