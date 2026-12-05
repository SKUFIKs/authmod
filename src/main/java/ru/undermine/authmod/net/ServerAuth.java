package ru.undermine.authmod.net;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

import javax.annotation.Nullable;
import javax.crypto.SecretKey;

import com.mojang.authlib.GameProfile;

import net.minecraft.network.Connection;
import net.minecraft.network.chat.Component;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.server.network.ServerCommonPacketListenerImpl;
import net.neoforged.neoforge.network.handling.IPayloadContext;

import ru.undermine.authmod.auth.ApiEndpoints;
import ru.undermine.authmod.auth.AuthLog;
import ru.undermine.authmod.auth.AuthServerConfig;
import ru.undermine.authmod.auth.JwtDecoder;
import ru.undermine.authmod.auth.MessageConfig;
import ru.undermine.authmod.auth.TokenInfo;
import ru.undermine.authmod.auth.TokenValidator;
import ru.undermine.authmod.server.AuthEnforcement;
import ru.undermine.authmod.server.AuthState;

/**
 * Server side of the auth flow.
 *
 * <p>During the configuration phase the server validates the token supplied by the
 * launcher or in-game login screen and remembers the negotiated AES session key.
 * A player without a valid token is allowed in only when
 * {@code allowUnauthenticatedJoin} is enabled; they stay in the restricted limbo
 * until /log or /reg sends a new token over the encrypted play-phase channel.
 */
public final class ServerAuth {
    private static final long HANDSHAKE_TTL_SECONDS = 300;
    private static final int CACHE_PRUNE_THRESHOLD = 1024;

    /** Per-connection pending ECDH handshake. */
    private static final Map<Connection, Pending> HANDSHAKES = new ConcurrentHashMap<>();
    /** Per-connection AES key negotiated during the configuration handshake. */
    private static final Map<Connection, SecretKey> SESSION_KEYS = new ConcurrentHashMap<>();
    /** sha256(token) -&gt; epoch second until which the API already accepted it. */
    private static final Map<String, Long> ACCEPTED_TOKENS = new ConcurrentHashMap<>();

    private record Pending(AuthCrypto.PendingHandshake handshake, long createdAt) {
    }

    private ServerAuth() {
    }

    public static void registerHandshake(Connection connection, AuthCrypto.PendingHandshake handshake) {
        long now = Instant.now().getEpochSecond();
        HANDSHAKES.entrySet().removeIf(entry -> now - entry.getValue().createdAt() > HANDSHAKE_TTL_SECONDS);
        HANDSHAKES.put(connection, new Pending(handshake, now));
    }

    public static void clearConnection(Connection connection) {
        HANDSHAKES.remove(connection);
        SESSION_KEYS.remove(connection);
    }

    public static void clearAllSessions() {
        HANDSHAKES.clear();
        SESSION_KEYS.clear();
    }

    @Nullable
    private static AuthCrypto.PendingHandshake takeHandshake(Connection connection) {
        Pending pending = HANDSHAKES.remove(connection);
        return pending == null ? null : pending.handshake();
    }

    // --- configuration phase -------------------------------------------------

    public static void handleToken(AuthTokenPayload payload, IPayloadContext context) {
        AuthCrypto.PendingHandshake handshake = takeHandshake(context.connection());

        if (!AuthServerConfig.ENABLED.get()) {
            finish(context);
            return;
        }

        if (handshake == null) {
            AuthLog.LOGGER.warn("Rejecting a client: no pending auth handshake for this connection");
            disconnect(context, MessageConfig.server("handshakeFailed", "message.authmod.server_handshake_failed", MessageConfig.Kind.ERROR));
            return;
        }

        if (payload.version() != AuthCrypto.PROTOCOL_VERSION) {
            AuthLog.LOGGER.warn("Rejecting a client: unsupported auth payload version {}", payload.version());
            disconnect(context, MessageConfig.server("handshakeFailed", "message.authmod.server_handshake_failed", MessageConfig.Kind.ERROR));
            return;
        }

        AuthCrypto.DecryptedToken decrypted = AuthCrypto.decryptFromClient(
                handshake, payload.clientPublicKey(), payload.iv(), payload.ciphertext());
        if (decrypted == null) {
            // Without the session key the player could not authenticate later either.
            AuthLog.LOGGER.warn("Rejecting a client: the encrypted token could not be decrypted");
            disconnect(context, MessageConfig.server("handshakeFailed", "message.authmod.server_handshake_failed", MessageConfig.Kind.ERROR));
            return;
        }

        // Keep the key: /log and /reg use it to send the token after the player has joined.
        SESSION_KEYS.put(context.connection(), decrypted.sessionKey());

        final String token = decrypted.token().trim();
        GameProfile profile = profile(context);
        UUID playerId = profile == null ? null : profile.getId();
        if (playerId != null) {
            AuthState.setAccountHint(playerId, payload.knownAccount());
        }

        AuthLog.LOGGER.info("[auth] Handshake: player={}, uuid={}, version={}, tokenPresent={}, knownAccount={}",
                profile == null ? "unknown" : profile.getName(),
                playerId,
                payload.version(),
                !token.isEmpty(),
                payload.knownAccount());
        AuthLog.LOGGER.debug("[auth] Handshake encrypted session key established: player={}", profile == null ? "unknown" : profile.getName());

        if (token.isEmpty()) {
            AuthLog.LOGGER.warn("[auth] Handshake without token: player={}", profile == null ? "unknown" : profile.getName());
            rejectLogin(context, playerId, MessageConfig.server("authRequired", "message.authmod.server_no_token", MessageConfig.Kind.ERROR));
            return;
        }

        TokenInfo info;
        try {
            info = JwtDecoder.decode(token, "encrypted handshake");
        } catch (IllegalArgumentException e) {
            AuthLog.LOGGER.warn("[auth] Handshake token is malformed: player={}, error={}",
                    profile == null ? "unknown" : profile.getName(), e.getMessage());
            rejectLogin(context, playerId, MessageConfig.server("tokenMalformed", "message.authmod.server_token_malformed", MessageConfig.Kind.ERROR));
            return;
        }

        AuthLog.LOGGER.info("[auth] Handshake token claims: player={}, {}", profile == null ? "unknown" : profile.getName(),
                AuthLog.tokenSummary(info));

        long now = Instant.now().getEpochSecond();
        if (info.isExpired(now)) {
            AuthLog.LOGGER.warn("[auth] Handshake token expired: player={}, expires={}",
                    profile == null ? "unknown" : profile.getName(), info.formattedExpiry());
            rejectLogin(context, playerId, MessageConfig.server("tokenExpired", "message.authmod.server_token_expired",
                    MessageConfig.Kind.WARNING, info.formattedExpiry()));
            return;
        }

        if (AuthServerConfig.BIND_TOKEN_TO_PLAYER.get()
                && profile != null && info.name() != null
                && !profile.getName().equalsIgnoreCase(info.name())) {
            AuthLog.LOGGER.warn("[auth] Handshake account mismatch: player={}, tokenAccount={}",
                    profile.getName(), info.name());
            rejectLogin(context, playerId,
                    MessageConfig.server("tokenMismatch", "message.authmod.server_token_mismatch", MessageConfig.Kind.ERROR));
            return;
        }

        if (isTokenCached(token, now)) {
            AuthLog.LOGGER.info("[auth] Handshake token accepted from cache: player={}", profile == null ? "unknown" : profile.getName());
            acceptLogin(context, playerId, token, info);
            return;
        }

        if (!AuthServerConfig.VALIDATE_WITH_API.get()) {
            AuthLog.LOGGER.info("[auth] Handshake token accepted without API validation: player={}", profile == null ? "unknown" : profile.getName());
            acceptLogin(context, playerId, token, info);
            return;
        }

        String baseUrl = AuthServerConfig.API_BASE_URL.get().trim();
        String endpoint = AuthServerConfig.VALIDATE_ENDPOINT.get().trim();
        int timeoutSeconds = AuthServerConfig.HTTP_TIMEOUT_SECONDS.get();
        AuthLog.LOGGER.debug("[auth] Handshake token validation: endpoint={}", ApiEndpoints.join(baseUrl, endpoint));

        TokenValidator.validateAsync(baseUrl, endpoint, timeoutSeconds, token).whenComplete((result, error) -> {
            if (error != null) {
                AuthLog.LOGGER.error("[auth] Token validation failed unexpectedly", error);
                context.enqueueWork(() -> onLoginValidation(context, playerId, token, info,
                        new TokenValidator.Result(TokenValidator.Outcome.ERROR, String.valueOf(error), "", "")));
                return;
            }
            context.enqueueWork(() -> onLoginValidation(context, playerId, token, info, result));
        });
    }

    private static void onLoginValidation(IPayloadContext context, @Nullable UUID playerId, String token,
                                          TokenInfo info, TokenValidator.Result result) {
        switch (result.outcome()) {
            case VALID -> acceptLogin(context, playerId, token, info);
            case INVALID -> {
                AuthLog.LOGGER.warn("[auth] Handshake token rejected: player={}, code={}, message={}, requestId={}",
                        info.name(), result.errorCode(), AuthLog.brief(result.message(), 200),
                        AuthLog.requestId(result.requestId()));
                rejectLogin(context, playerId, MessageConfig.server("tokenInvalid", "message.authmod.server_token_invalid", MessageConfig.Kind.ERROR));
            }
            case ERROR -> {
                AuthLog.LOGGER.warn("[auth] Handshake token validation error: player={}, message={}, requestId={}",
                        info.name(), AuthLog.brief(result.message(), 200), AuthLog.requestId(result.requestId()));
                if (AuthServerConfig.DISCONNECT_ON_VALIDATION_ERROR.get()) {
                    disconnect(context, MessageConfig.server("validationUnavailable", "message.authmod.server_validation_unavailable", MessageConfig.Kind.WARNING));
                } else {
                    rejectLogin(context, playerId,
                            MessageConfig.server("validationUnavailable", "message.authmod.server_validation_unavailable", MessageConfig.Kind.WARNING));
                }
            }
        }
    }

    private static void acceptLogin(IPayloadContext context, @Nullable UUID playerId, String token, TokenInfo info) {
        if (playerId != null) {
            AuthState.markAuthenticated(playerId);
        }
        cacheToken(token, info);
        AuthLog.LOGGER.info("[auth] Authenticated (handshake): player={}, {}", info.name(), AuthLog.tokenSummary(info));
        finish(context);
    }

    private static void rejectLogin(IPayloadContext context, @Nullable UUID playerId, Component reason) {
        if (playerId != null) {
            AuthState.markUnauthenticated(playerId, reason);
        }

        AuthLog.LOGGER.warn("[auth] Login rejected: player={}, reason={}, limbo={}",
                playerId == null ? "unknown" : playerId,
                reason.getString(),
                AuthServerConfig.ALLOW_UNAUTHENTICATED_JOIN.get());

        if (AuthServerConfig.ALLOW_UNAUTHENTICATED_JOIN.get()) {
            AuthLog.LOGGER.info("[auth] Player enters limbo: uuid={}", playerId);
            finish(context);
        } else {
            disconnect(context, reason);
        }
    }

    // --- play phase: /log and /reg -------------------------------------------

    public static void handleSessionToken(AuthSessionPayload payload, IPayloadContext context) {
        if (!(context.player() instanceof ServerPlayer player) || !AuthServerConfig.ENABLED.get()) {
            return;
        }

        UUID playerId = player.getUUID();
        if (AuthState.isAuthenticated(playerId)) {
            AuthLog.LOGGER.info("[auth] /log ignored, already authenticated: player={}", player.getGameProfile().getName());
            player.sendSystemMessage(MessageConfig.server("alreadyAuthenticated", "authmod.auth.already_authenticated", MessageConfig.Kind.INFO));
            return;
        }

        AuthLog.LOGGER.info("[auth] /log attempt: player={}", player.getGameProfile().getName());

        if (!AuthState.attemptDue(playerId, AuthServerConfig.AUTH_ATTEMPT_COOLDOWN_SECONDS.get())) {
            AuthLog.LOGGER.warn("[auth] /log throttled: player={}", player.getGameProfile().getName());
            player.sendSystemMessage(MessageConfig.server("tooFast", "authmod.auth.too_fast", MessageConfig.Kind.WARNING));
            return;
        }

        if (payload.version() != AuthCrypto.PROTOCOL_VERSION) {
            AuthLog.LOGGER.warn("[auth] /log failed: player={}, protocol={}", player.getGameProfile().getName(), payload.version());
            player.sendSystemMessage(MessageConfig.server("loginFailed", "authmod.auth.login_failed", MessageConfig.Kind.ERROR, "protocol mismatch"));
            return;
        }

        SecretKey key = SESSION_KEYS.get(context.connection());
        if (key == null) {
            AuthLog.LOGGER.warn("[auth] /log failed: player={}, secure session missing", player.getGameProfile().getName());
            player.sendSystemMessage(MessageConfig.server("sessionLost", "authmod.auth.session_lost", MessageConfig.Kind.ERROR));
            return;
        }

        String decrypted = AuthCrypto.decryptWithKey(key, payload.iv(), payload.ciphertext());
        if (decrypted == null) {
            AuthLog.LOGGER.warn("[auth] /log failed: player={}, token decryption failed", player.getGameProfile().getName());
            player.sendSystemMessage(MessageConfig.server("loginFailed", "authmod.auth.login_failed", MessageConfig.Kind.ERROR, "decryption failed"));
            return;
        }
        final String token = decrypted.trim();
        if (token.isEmpty()) {
            AuthLog.LOGGER.warn("[auth] /log failed: player={}, empty token", player.getGameProfile().getName());
            player.sendSystemMessage(MessageConfig.server("loginFailed", "authmod.auth.login_failed", MessageConfig.Kind.ERROR, "empty token"));
            return;
        }

        TokenInfo info;
        try {
            info = JwtDecoder.decode(token, "session channel");
        } catch (IllegalArgumentException e) {
            AuthLog.LOGGER.warn("[auth] /log failed: player={}, malformed token: {}", player.getGameProfile().getName(), e.getMessage());
            player.sendSystemMessage(MessageConfig.server("loginFailed", "authmod.auth.login_failed", MessageConfig.Kind.ERROR, "malformed token"));
            return;
        }

        AuthLog.LOGGER.info("[auth] /log token claims: player={}, {}", player.getGameProfile().getName(), AuthLog.tokenSummary(info));

        if (info.isExpired(Instant.now().getEpochSecond())) {
            AuthLog.LOGGER.warn("[auth] /log failed: player={}, token expired at {}", player.getGameProfile().getName(), info.formattedExpiry());
            player.sendSystemMessage(MessageConfig.server("loginFailed", "authmod.auth.login_failed", MessageConfig.Kind.ERROR, "expired token"));
            return;
        }

        if (AuthServerConfig.BIND_TOKEN_TO_PLAYER.get()
                && info.name() != null
                && !player.getGameProfile().getName().equalsIgnoreCase(info.name())) {
            AuthLog.LOGGER.warn("[auth] /log account mismatch: player={}, tokenAccount={}",
                    player.getGameProfile().getName(), info.name());
            player.sendSystemMessage(MessageConfig.server("tokenMismatch", "message.authmod.server_token_mismatch", MessageConfig.Kind.ERROR));
            return;
        }

        if (isTokenCached(token, Instant.now().getEpochSecond())) {
            AuthLog.LOGGER.info("[auth] /log token accepted from cache: player={}", player.getGameProfile().getName());
            acceptSession(player, token, info);
            return;
        }

        if (!AuthServerConfig.VALIDATE_WITH_API.get()) {
            AuthLog.LOGGER.info("[auth] /log token accepted without API validation: player={}", player.getGameProfile().getName());
            acceptSession(player, token, info);
            return;
        }

        String baseUrl = AuthServerConfig.API_BASE_URL.get().trim();
        String endpoint = AuthServerConfig.VALIDATE_ENDPOINT.get().trim();
        int timeoutSeconds = AuthServerConfig.HTTP_TIMEOUT_SECONDS.get();
        AuthLog.LOGGER.debug("[auth] /log token validation: player={}, endpoint={}",
                player.getGameProfile().getName(), ApiEndpoints.join(baseUrl, endpoint));

        TokenValidator.validateAsync(baseUrl, endpoint, timeoutSeconds, token).whenComplete((result, error) -> {
            if (error != null) {
                AuthLog.LOGGER.error("[auth] /log token validation failed unexpectedly", error);
                context.enqueueWork(() -> player.sendSystemMessage(
                        MessageConfig.server("loginFailed", "authmod.auth.login_failed", MessageConfig.Kind.ERROR, String.valueOf(error))));
                return;
            }
            context.enqueueWork(() -> onSessionValidation(player, token, info, result));
        });
    }

    private static void onSessionValidation(ServerPlayer player, String token, TokenInfo info, TokenValidator.Result result) {
        switch (result.outcome()) {
            case VALID -> acceptSession(player, token, info);
            case INVALID -> {
                AuthLog.LOGGER.warn("[auth] /log rejected: player={}, code={}, message={}, requestId={}",
                        player.getGameProfile().getName(), result.errorCode(), AuthLog.brief(result.message(), 200),
                        AuthLog.requestId(result.requestId()));
                player.sendSystemMessage(MessageConfig.server("loginFailed", "authmod.auth.login_failed", MessageConfig.Kind.ERROR, detail(result)));
            }
            case ERROR -> {
                AuthLog.LOGGER.warn("[auth] /log validation error: player={}, message={}, requestId={}",
                        player.getGameProfile().getName(), AuthLog.brief(result.message(), 200),
                        AuthLog.requestId(result.requestId()));
                player.sendSystemMessage(MessageConfig.server("loginFailed", "authmod.auth.login_failed", MessageConfig.Kind.ERROR, result.message()));
            }
        }
    }

    private static void acceptSession(ServerPlayer player, String token, TokenInfo info) {
        AuthState.markAuthenticated(player.getUUID());
        cacheToken(token, info);
        AuthEnforcement.clearBlindness(player);
        player.sendSystemMessage(MessageConfig.server("loginSuccess", "authmod.auth.login_success", MessageConfig.Kind.SUCCESS,
                info.name() == null ? player.getGameProfile().getName() : info.name()));
        AuthLog.LOGGER.info("[auth] Authenticated via /log: player={}, {}", player.getGameProfile().getName(),
                AuthLog.tokenSummary(info));
    }

    /**
     * Client learned from the API that the account exists (or not) and updates the
     * /log vs /reg hint shown in the limbo reminders.
     */
    public static void handleAccountHint(AuthAccountHintPayload payload, IPayloadContext context) {
        if (context.player() instanceof ServerPlayer player && AuthServerConfig.ENABLED.get()) {
            AuthState.setAccountHint(player.getUUID(), payload.knownAccount());
            AuthLog.LOGGER.debug("[auth] Account hint updated: player={}, knownAccount={}",
                    player.getGameProfile().getName(), payload.knownAccount());
        }
    }

    // --- helpers -------------------------------------------------------------

    @Nullable
    private static GameProfile profile(IPayloadContext context) {
        try {
            if (context.listener() instanceof ServerCommonPacketListenerImpl listener) {
                return listener.getOwner();
            }
        } catch (RuntimeException ignored) {
            // Unexpected listener type.
        }
        return null;
    }

    private static String detail(TokenValidator.Result result) {
        String message = result.message() == null || result.message().isBlank() ? "invalid token" : result.message();
        return result.errorCode() == null || result.errorCode().isBlank()
                ? message
                : result.errorCode() + ": " + message;
    }

    private static void finish(IPayloadContext context) {
        HANDSHAKES.remove(context.connection());
        try {
            context.finishCurrentTask(AuthConfigurationTask.TYPE);
        } catch (RuntimeException e) {
            AuthLog.LOGGER.debug("Could not finish the auth configuration task: {}", e.toString());
        }
    }

    private static void disconnect(IPayloadContext context, Component reason) {
        clearConnection(context.connection());
        try {
            context.disconnect(reason);
        } catch (RuntimeException e) {
            AuthLog.LOGGER.debug("Could not disconnect the client: {}", e.toString());
        }
    }

    // --- validation cache ---------------------------------------------------

    private static boolean isTokenCached(String token, long nowEpochSeconds) {
        int ttl = AuthServerConfig.VALIDATION_CACHE_SECONDS.get();
        if (ttl <= 0) {
            return false;
        }
        String key = hash(token);
        Long validUntil = ACCEPTED_TOKENS.get(key);
        if (validUntil == null) {
            return false;
        }
        if (validUntil <= nowEpochSeconds) {
            ACCEPTED_TOKENS.remove(key);
            return false;
        }
        return true;
    }

    private static void cacheToken(String token, TokenInfo info) {
        int ttl = AuthServerConfig.VALIDATION_CACHE_SECONDS.get();
        if (ttl <= 0) {
            return;
        }
        long now = Instant.now().getEpochSecond();
        long validUntil = now + ttl;
        if (info.hasExpiry()) {
            validUntil = Math.min(validUntil, info.expiresAtEpochSeconds());
        }
        if (validUntil <= now) {
            return;
        }
        if (ACCEPTED_TOKENS.size() > CACHE_PRUNE_THRESHOLD) {
            ACCEPTED_TOKENS.entrySet().removeIf(entry -> entry.getValue() <= now);
        }
        ACCEPTED_TOKENS.put(hash(token), validUntil);
    }

    private static String hash(String token) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(token.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            return token; // SHA-256 is mandatory for every JVM; this is unreachable.
        }
    }
}
