package ru.undermine.authmod.net;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.annotation.Nullable;
import javax.crypto.SecretKey;

import com.mojang.authlib.GameProfile;

import net.minecraft.network.Connection;
import net.minecraft.network.ConnectionProtocol;
import net.minecraft.network.chat.Component;
import net.minecraft.server.MinecraftServer;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.server.network.ServerCommonPacketListenerImpl;
import net.neoforged.neoforge.network.handling.IPayloadContext;

import ru.undermine.authmod.auth.ApiEndpoints;
import ru.undermine.authmod.auth.AuthLog;
import ru.undermine.authmod.auth.AuthServerConfig;
import ru.undermine.authmod.auth.JwtDecoder;
import ru.undermine.authmod.auth.MessageConfig;
import ru.undermine.authmod.auth.ServerIdentity;
import ru.undermine.authmod.auth.ServerIdentityProvider;
import ru.undermine.authmod.auth.ServerProofValidator;
import ru.undermine.authmod.auth.TokenInfo;
import ru.undermine.authmod.auth.TokenValidator;
import ru.undermine.authmod.server.AuthEnforcement;
import ru.undermine.authmod.server.AuthState;

/**
 * Server side of the auth flow.
 *
 * <p>Protocol v3 validates signed server challenges and server-scoped proofs issued by the
 * UnderMine API; the game server never receives the user's bearer token. Legacy v2 bearer
 * validation remains available only when {@code serverId} is empty.
 */
public final class ServerAuth {
    private static final long HANDSHAKE_TTL_SECONDS = 300;
    private static final int CACHE_PRUNE_THRESHOLD = 1024;
    private static final int MAX_CONCURRENT_VALIDATIONS = 16;
    private static final int TICK_CLEANUP_INTERVAL = 20;

    /** Per-connection pending challenge (configuration or play phase). */
    private static final Map<Connection, Pending> HANDSHAKES = new ConcurrentHashMap<>();
    /** Per-connection AES key negotiated during the handshake. */
    private static final Map<Connection, SecretKey> SESSION_KEYS = new ConcurrentHashMap<>();
    /** Connection -> player UUID for cleanup of entries created during configuration. */
    private static final Map<Connection, UUID> CONNECTION_PLAYERS = new ConcurrentHashMap<>();
    /** Authenticated sessions that are periodically rechecked / expiry-checked while online. */
    private static final Map<UUID, ActiveSession> ACTIVE_SESSIONS = new ConcurrentHashMap<>();
    private static final Semaphore VALIDATION_SLOTS = new Semaphore(MAX_CONCURRENT_VALIDATIONS);
    /** Legacy sha256(token) -&gt; epoch second until which the API already accepted the bearer token. */
    private static final Map<String, Long> ACCEPTED_TOKENS = new ConcurrentHashMap<>();
    private static int tickCounter;

    private record Pending(AuthCrypto.PendingHandshake handshake, long createdAt,
                           int protocolVersion, String serverId) {
    }

    private static final class ActiveSession {
        private final Connection connection;
        @Nullable
        private final String bearerToken;
        private final long expiresAtEpochSeconds;
        private final AtomicBoolean checking = new AtomicBoolean();
        private volatile long nextCheckAtEpochSeconds;

        private ActiveSession(Connection connection, @Nullable String bearerToken,
                              long expiresAtEpochSeconds, long nextCheckAtEpochSeconds) {
            this.connection = connection;
            this.bearerToken = bearerToken;
            this.expiresAtEpochSeconds = expiresAtEpochSeconds;
            this.nextCheckAtEpochSeconds = nextCheckAtEpochSeconds;
        }
    }

    private ServerAuth() {
    }

    public static void registerHandshake(Connection connection, AuthCrypto.PendingHandshake handshake,
                                         int protocolVersion, String serverId) {
        long now = Instant.now().getEpochSecond();
        pruneDisconnected();
        HANDSHAKES.entrySet().removeIf(entry ->
                !entry.getKey().isConnected() || now - entry.getValue().createdAt() > HANDSHAKE_TTL_SECONDS);
        HANDSHAKES.put(connection, new Pending(handshake, now, protocolVersion, serverId));
    }

    public static void clearConnection(Connection connection) {
        removeConnection(connection, false);
    }

    public static void clearAllSessions() {
        HANDSHAKES.clear();
        SESSION_KEYS.clear();
        CONNECTION_PLAYERS.clear();
        ACTIVE_SESSIONS.clear();
        ACCEPTED_TOKENS.clear();
        tickCounter = 0;
    }

    public static void serverTick(MinecraftServer server) {
        if ((++tickCounter % TICK_CLEANUP_INTERVAL) != 0) {
            return;
        }
        pruneDisconnected();
        revalidateSessions(server);
    }

    private static void pruneDisconnected() {
        for (Connection connection : CONNECTION_PLAYERS.keySet()) {
            if (!connection.isConnected()) {
                removeConnection(connection, true);
            }
        }
        HANDSHAKES.keySet().removeIf(connection -> !connection.isConnected());
        SESSION_KEYS.keySet().removeIf(connection -> !connection.isConnected());
    }

    private static void removeConnection(Connection connection, boolean clearAuthState) {
        HANDSHAKES.remove(connection);
        SESSION_KEYS.remove(connection);
        UUID playerId = CONNECTION_PLAYERS.remove(connection);
        if (playerId != null) {
            ActiveSession session = ACTIVE_SESSIONS.get(playerId);
            if (session != null && session.connection == connection) {
                ACTIVE_SESSIONS.remove(playerId, session);
                if (clearAuthState) {
                    AuthState.clear(playerId);
                }
            }
        }
    }

    @Nullable
    private static Pending takeHandshake(Connection connection) {
        return HANDSHAKES.remove(connection);
    }

    // --- handshake / token entry point (configuration and play) ---------------

    public static void handleToken(AuthTokenPayload payload, IPayloadContext context) {
        boolean configuration = context.protocol() == ConnectionProtocol.CONFIGURATION;
        Pending pending = takeHandshake(context.connection());

        if (!AuthServerConfig.ENABLED.get()) {
            if (configuration) {
                finish(context);
            }
            return;
        }

        if (pending == null) {
            AuthLog.LOGGER.warn("[auth] Rejecting a client: no pending auth handshake for this connection");
            rejectHandshake(context, configuration, MessageConfig.server("handshakeFailed",
                    "message.authmod.server_handshake_failed", MessageConfig.Kind.ERROR));
            return;
        }

        if (payload.version() != pending.protocolVersion()) {
            AuthLog.LOGGER.warn("[auth] Rejecting a client: unsupported auth payload version {} (expected {})",
                    payload.version(), pending.protocolVersion());
            rejectHandshake(context, configuration, MessageConfig.server("handshakeFailed",
                    "message.authmod.server_handshake_failed", MessageConfig.Kind.ERROR));
            return;
        }

        AuthCrypto.DecryptedToken decrypted = AuthCrypto.decryptFromClient(
                pending.handshake(), payload.clientPublicKey(), payload.iv(), payload.ciphertext());
        if (decrypted == null) {
            AuthLog.LOGGER.warn("[auth] Rejecting a client: the encrypted credential could not be decrypted");
            rejectHandshake(context, configuration, MessageConfig.server("handshakeFailed",
                    "message.authmod.server_handshake_failed", MessageConfig.Kind.ERROR));
            return;
        }

        // Keep the key: legacy /log and /reg use it to send the token after the player has joined.
        SESSION_KEYS.put(context.connection(), decrypted.sessionKey());

        final String credential = decrypted.token().trim();
        GameProfile profile = profile(context);
        if (profile == null && !configuration && context.player() instanceof ServerPlayer player) {
            profile = player.getGameProfile();
        }
        UUID playerId = profile == null ? null : profile.getId();
        if (playerId != null) {
            CONNECTION_PLAYERS.put(context.connection(), playerId);
            AuthState.setAccountHint(playerId, payload.knownAccount());
        }

        if (!configuration && playerId != null && AuthState.isAuthenticated(playerId)) {
            return;
        }

        AuthLog.LOGGER.info("[auth] Handshake: player={}, uuid={}, protocol={}, serverId={}, credentialPresent={}",
                profile == null ? "unknown" : profile.getName(),
                playerId,
                pending.protocolVersion(),
                pending.serverId(),
                !credential.isEmpty());

        if (credential.isEmpty()) {
            AuthLog.LOGGER.warn("[auth] Handshake without credential: player={}",
                    profile == null ? "unknown" : profile.getName());
            rejectUnauthenticated(context, configuration, playerId,
                    MessageConfig.server("authRequired", "message.authmod.server_no_token",
                            MessageConfig.Kind.ERROR));
            return;
        }

        if (pending.protocolVersion() == AuthCrypto.PROTOCOL_VERSION) {
            handleProofValidation(context, configuration, playerId, profile, credential, pending);
        } else if (configuration) {
            handleLegacyBearerValidation(context, playerId, profile, credential);
        } else {
            rejectUnauthenticated(context, false, playerId,
                    MessageConfig.server("handshakeFailed", "message.authmod.server_handshake_failed",
                            MessageConfig.Kind.ERROR));
        }
    }

    // --- protocol v3: server-scoped proof -------------------------------------

    private static void handleProofValidation(IPayloadContext context, boolean configuration,
                                              @Nullable UUID playerId, @Nullable GameProfile profile,
                                              String proof, Pending pending) {
        String baseUrl = AuthServerConfig.API_BASE_URL.get().trim();
        String endpoint = AuthServerConfig.VALIDATE_SERVER_PROOF_ENDPOINT.get().trim();
        int timeoutSeconds = AuthServerConfig.HTTP_TIMEOUT_SECONDS.get();
        AuthLog.LOGGER.debug("[auth] Server proof validation: player={}, serverId={}, endpoint={}",
                profile == null ? "unknown" : profile.getName(),
                pending.serverId(),
                ApiEndpoints.join(baseUrl, endpoint));

        validateServerProofLimited(baseUrl, endpoint, timeoutSeconds, pending.serverId(), proof)
                .whenComplete((result, error) -> {
                    if (error != null) {
                        AuthLog.LOGGER.error("[auth] Server proof validation failed unexpectedly", error);
                        result = new ServerProofValidator.Result(
                                ServerProofValidator.Outcome.ERROR,
                                String.valueOf(error), "", "", null, null, null, "", "");
                    }
                    ServerProofValidator.Result finalResult = result;
                    String expectedNonce = AuthCrypto.base64Url(pending.handshake().nonce());
                    context.enqueueWork(() -> onProofValidation(
                            context, configuration, playerId, profile, expectedNonce, finalResult));
                });
    }

    private static void onProofValidation(IPayloadContext context, boolean configuration,
                                          @Nullable UUID playerId, @Nullable GameProfile profile,
                                          String expectedNonce, ServerProofValidator.Result result) {
        if (!context.connection().isConnected()) {
            clearConnection(context.connection());
            return;
        }
        ServerPlayer player = null;
        if (!configuration) {
            player = context.player() instanceof ServerPlayer p ? p : null;
            if (player == null) {
                return;
            }
        }
        GameProfile effectiveProfile = configuration
                ? profile
                : (player == null ? null : player.getGameProfile());

        switch (result.outcome()) {
            case VALID -> {
                if (!expectedNonce.equals(result.nonce())) {
                    AuthLog.LOGGER.warn("[auth] Server proof nonce mismatch: player={}, expectedNoncePresent=true, responseNoncePresent={}",
                            effectiveProfile == null ? "unknown" : effectiveProfile.getName(),
                            !result.nonce().isBlank());
                    if (configuration) {
                        rejectLogin(context, playerId, MessageConfig.server("tokenInvalid",
                                "message.authmod.server_token_invalid", MessageConfig.Kind.ERROR));
                    } else {
                        player.sendSystemMessage(MessageConfig.server("loginFailed",
                                "authmod.auth.login_failed", MessageConfig.Kind.ERROR, "nonce mismatch"));
                    }
                    return;
                }
                if (AuthServerConfig.BIND_TOKEN_TO_PLAYER.get()
                        && effectiveProfile != null
                        && (result.login() == null
                            || !effectiveProfile.getName().equalsIgnoreCase(result.login()))) {
                    AuthLog.LOGGER.warn("[auth] Server proof account mismatch: player={}, proofAccount={}",
                            effectiveProfile.getName(), AuthLog.brief(result.login(), 64));
                    if (configuration) {
                        rejectLogin(context, playerId,
                                MessageConfig.server("tokenMismatch", "message.authmod.server_token_mismatch",
                                        MessageConfig.Kind.ERROR));
                    } else {
                        player.sendSystemMessage(MessageConfig.server("tokenMismatch",
                                "message.authmod.server_token_mismatch", MessageConfig.Kind.ERROR));
                    }
                    return;
                }
                if (configuration) {
                    acceptLoginProof(context, playerId, result);
                } else {
                    acceptSessionProof(player, result);
                }
            }
            case INVALID -> {
                AuthLog.LOGGER.warn("[auth] Server proof rejected: player={}, code={}, message={}, requestId={}",
                        AuthLog.brief(result.login(), 64), result.errorCode(),
                        AuthLog.brief(result.message(), 200), AuthLog.requestId(result.requestId()));
                if (configuration) {
                    rejectLogin(context, playerId, MessageConfig.server("tokenInvalid",
                            "message.authmod.server_token_invalid", MessageConfig.Kind.ERROR));
                } else {
                    player.sendSystemMessage(MessageConfig.server("loginFailed",
                            "authmod.auth.login_failed", MessageConfig.Kind.ERROR, detail(result)));
                }
            }
            case ERROR -> {
                AuthLog.LOGGER.warn("[auth] Server proof validation error: player={}, message={}, requestId={}",
                        AuthLog.brief(result.login(), 64), AuthLog.brief(result.message(), 200),
                        AuthLog.requestId(result.requestId()));
                if (configuration) {
                    if (AuthServerConfig.DISCONNECT_ON_VALIDATION_ERROR.get()) {
                        disconnect(context, MessageConfig.server("validationUnavailable",
                                "message.authmod.server_validation_unavailable", MessageConfig.Kind.WARNING));
                    } else {
                        rejectLogin(context, playerId, MessageConfig.server("validationUnavailable",
                                "message.authmod.server_validation_unavailable", MessageConfig.Kind.WARNING));
                    }
                } else {
                    player.sendSystemMessage(MessageConfig.server("loginFailed",
                            "authmod.auth.login_failed", MessageConfig.Kind.ERROR, result.message()));
                }
            }
        }
    }

    private static void acceptLoginProof(IPayloadContext context, @Nullable UUID playerId,
                                         ServerProofValidator.Result result) {
        if (!context.connection().isConnected()) {
            clearConnection(context.connection());
            return;
        }
        if (playerId != null) {
            AuthState.markAuthenticated(playerId);
            rememberProofSession(playerId, context.connection());
        }
        AuthLog.LOGGER.info("[auth] Authenticated (server proof): player={}, login={}, userId={}, role={}",
                AuthLog.brief(result.login(), 64), AuthLog.brief(result.login(), 64),
                AuthLog.brief(result.userId(), 64), AuthLog.brief(result.role(), 64));
        finish(context);
    }

    private static void acceptSessionProof(ServerPlayer player, ServerProofValidator.Result result) {
        UUID playerId = player.getUUID();
        Connection connection = player.connection.getConnection();
        CONNECTION_PLAYERS.put(connection, playerId);
        AuthState.markAuthenticated(playerId);
        rememberProofSession(playerId, connection);
        AuthEnforcement.clearBlindness(player);
        String name = result.login() == null ? player.getGameProfile().getName() : result.login();
        player.sendSystemMessage(MessageConfig.server("loginSuccess", "authmod.auth.login_success",
                MessageConfig.Kind.SUCCESS, name));
        AuthLog.LOGGER.info("[auth] Authenticated via server proof: player={}, login={}, userId={}, role={}",
                player.getGameProfile().getName(), AuthLog.brief(result.login(), 64),
                AuthLog.brief(result.userId(), 64), AuthLog.brief(result.role(), 64));
    }

    // --- play phase: /log and /reg -------------------------------------------

    public static void handleSessionChallengeRequest(AuthSessionChallengeRequestPayload payload,
                                                     IPayloadContext context) {
        if (!(context.player() instanceof ServerPlayer player) || !AuthServerConfig.ENABLED.get()) {
            return;
        }
        UUID playerId = player.getUUID();
        if (AuthState.isAuthenticated(playerId)) {
            return;
        }
        if (payload.version() != AuthCrypto.PROTOCOL_VERSION) {
            player.sendSystemMessage(MessageConfig.server("sessionLost", "authmod.auth.session_lost",
                    MessageConfig.Kind.ERROR));
            return;
        }
        if (!AuthState.attemptDue(playerId, AuthServerConfig.AUTH_ATTEMPT_COOLDOWN_SECONDS.get())) {
            player.sendSystemMessage(MessageConfig.server("tooFast", "authmod.auth.too_fast",
                    MessageConfig.Kind.WARNING));
            return;
        }
        ServerIdentity identity = ServerIdentityProvider.getIfConfigured();
        if (identity == null) {
            AuthLog.LOGGER.warn("[auth] Cannot issue play-phase proof challenge: serverId is not configured");
            player.sendSystemMessage(MessageConfig.server("sessionLost", "authmod.auth.session_lost",
                    MessageConfig.Kind.ERROR));
            return;
        }

        AuthCrypto.PendingHandshake handshake = AuthCrypto.newHandshake();
        AuthChallengePayload challenge;
        try {
            challenge = AuthConfigurationTask.prepareChallenge(
                    context.connection(), identity, handshake);
        } catch (RuntimeException e) {
            AuthLog.LOGGER.error("[auth] Could not sign play-phase challenge: {}", e.toString());
            player.sendSystemMessage(MessageConfig.server("sessionLost", "authmod.auth.session_lost",
                    MessageConfig.Kind.ERROR));
            return;
        }
        AuthLog.LOGGER.info("[auth] Issued play-phase challenge: player={}, serverId={}",
                player.getGameProfile().getName(), identity.serverId());
        context.reply(challenge);
    }

    /**
     * Legacy v2 play-phase token path. Proof-configured servers reject it.
     */
    public static void handleSessionToken(AuthSessionPayload payload, IPayloadContext context) {
        if (!(context.player() instanceof ServerPlayer player) || !AuthServerConfig.ENABLED.get()) {
            return;
        }
        if (ServerIdentityProvider.isProofConfigured()) {
            AuthLog.LOGGER.warn("[auth] Rejecting legacy bearer session token on a proof-configured server: player={}",
                    player.getGameProfile().getName());
            player.sendSystemMessage(MessageConfig.server("sessionLost", "authmod.auth.session_lost",
                    MessageConfig.Kind.ERROR));
            return;
        }

        UUID playerId = player.getUUID();
        if (AuthState.isAuthenticated(playerId)) {
            AuthLog.LOGGER.info("[auth] /log ignored, already authenticated: player={}",
                    player.getGameProfile().getName());
            player.sendSystemMessage(MessageConfig.server("alreadyAuthenticated",
                    "authmod.auth.already_authenticated", MessageConfig.Kind.INFO));
            return;
        }

        AuthLog.LOGGER.info("[auth] /log attempt: player={}", player.getGameProfile().getName());
        if (!AuthState.attemptDue(playerId, AuthServerConfig.AUTH_ATTEMPT_COOLDOWN_SECONDS.get())) {
            AuthLog.LOGGER.warn("[auth] /log throttled: player={}", player.getGameProfile().getName());
            player.sendSystemMessage(MessageConfig.server("tooFast", "authmod.auth.too_fast",
                    MessageConfig.Kind.WARNING));
            return;
        }
        if (payload.version() != AuthCrypto.LEGACY_PROTOCOL_VERSION) {
            AuthLog.LOGGER.warn("[auth] /log failed: player={}, protocol={}",
                    player.getGameProfile().getName(), payload.version());
            player.sendSystemMessage(MessageConfig.server("loginFailed", "authmod.auth.login_failed",
                    MessageConfig.Kind.ERROR, "protocol mismatch"));
            return;
        }

        SecretKey key = SESSION_KEYS.get(context.connection());
        if (key == null) {
            AuthLog.LOGGER.warn("[auth] /log failed: player={}, secure session missing",
                    player.getGameProfile().getName());
            player.sendSystemMessage(MessageConfig.server("sessionLost", "authmod.auth.session_lost",
                    MessageConfig.Kind.ERROR));
            return;
        }

        String decrypted = AuthCrypto.decryptWithKey(key, payload.iv(), payload.ciphertext());
        if (decrypted == null) {
            AuthLog.LOGGER.warn("[auth] /log failed: player={}, token decryption failed",
                    player.getGameProfile().getName());
            player.sendSystemMessage(MessageConfig.server("loginFailed", "authmod.auth.login_failed",
                    MessageConfig.Kind.ERROR, "decryption failed"));
            return;
        }
        final String token = decrypted.trim();
        if (token.isEmpty()) {
            AuthLog.LOGGER.warn("[auth] /log failed: player={}, empty token", player.getGameProfile().getName());
            player.sendSystemMessage(MessageConfig.server("loginFailed", "authmod.auth.login_failed",
                    MessageConfig.Kind.ERROR, "empty token"));
            return;
        }

        TokenInfo info;
        try {
            info = JwtDecoder.decode(token, "session channel");
        } catch (IllegalArgumentException e) {
            AuthLog.LOGGER.warn("[auth] /log failed: player={}, malformed token: {}",
                    player.getGameProfile().getName(), e.getMessage());
            player.sendSystemMessage(MessageConfig.server("loginFailed", "authmod.auth.login_failed",
                    MessageConfig.Kind.ERROR, "malformed token"));
            return;
        }

        AuthLog.LOGGER.info("[auth] /log token claims: player={}, {}",
                player.getGameProfile().getName(), AuthLog.tokenSummary(info));
        if (info.isExpired(Instant.now().getEpochSecond())) {
            AuthLog.LOGGER.warn("[auth] /log failed: player={}, token expired at {}",
                    player.getGameProfile().getName(), info.formattedExpiry());
            player.sendSystemMessage(MessageConfig.server("loginFailed", "authmod.auth.login_failed",
                    MessageConfig.Kind.ERROR, "expired token"));
            return;
        }
        if (AuthServerConfig.BIND_TOKEN_TO_PLAYER.get()
                && (info.name() == null
                    || !player.getGameProfile().getName().equalsIgnoreCase(info.name()))) {
            AuthLog.LOGGER.warn("[auth] /log account mismatch: player={}, tokenAccount={}",
                    player.getGameProfile().getName(), AuthLog.brief(info.name(), 64));
            player.sendSystemMessage(MessageConfig.server("tokenMismatch",
                    "message.authmod.server_token_mismatch", MessageConfig.Kind.ERROR));
            return;
        }

        if (isTokenCached(token, Instant.now().getEpochSecond())) {
            AuthLog.LOGGER.info("[auth] /log token accepted from cache: player={}",
                    player.getGameProfile().getName());
            acceptSessionLegacy(player, token, info);
            return;
        }
        if (!AuthServerConfig.VALIDATE_WITH_API.get()) {
            AuthLog.LOGGER.info("[auth] /log token accepted without API validation: player={}",
                    player.getGameProfile().getName());
            acceptSessionLegacy(player, token, info);
            return;
        }

        String baseUrl = AuthServerConfig.API_BASE_URL.get().trim();
        String endpoint = AuthServerConfig.VALIDATE_ENDPOINT.get().trim();
        int timeoutSeconds = AuthServerConfig.HTTP_TIMEOUT_SECONDS.get();
        AuthLog.LOGGER.debug("[auth] /log token validation: player={}, endpoint={}",
                player.getGameProfile().getName(), ApiEndpoints.join(baseUrl, endpoint));
        validateTokenLimited(baseUrl, endpoint, timeoutSeconds, token).whenComplete((result, error) -> {
            if (error != null) {
                AuthLog.LOGGER.error("[auth] /log token validation failed unexpectedly", error);
                context.enqueueWork(() -> player.sendSystemMessage(
                        MessageConfig.server("loginFailed", "authmod.auth.login_failed",
                                MessageConfig.Kind.ERROR, String.valueOf(error))));
                return;
            }
            context.enqueueWork(() -> onSessionValidation(player, token, info, result));
        });
    }

    // --- legacy v2 bearer validation ------------------------------------------

    private static void handleLegacyBearerValidation(IPayloadContext context, @Nullable UUID playerId,
                                                     @Nullable GameProfile profile, String token) {
        TokenInfo info;
        try {
            info = JwtDecoder.decode(token, "encrypted handshake");
        } catch (IllegalArgumentException e) {
            AuthLog.LOGGER.warn("[auth] Handshake token is malformed: player={}, error={}",
                    profile == null ? "unknown" : profile.getName(), e.getMessage());
            rejectLogin(context, playerId, MessageConfig.server("tokenMalformed",
                    "message.authmod.server_token_malformed", MessageConfig.Kind.ERROR));
            return;
        }

        AuthLog.LOGGER.info("[auth] Handshake token claims: player={}, {}",
                profile == null ? "unknown" : profile.getName(), AuthLog.tokenSummary(info));
        long now = Instant.now().getEpochSecond();
        if (info.isExpired(now)) {
            AuthLog.LOGGER.warn("[auth] Handshake token expired: player={}, expires={}",
                    profile == null ? "unknown" : profile.getName(), info.formattedExpiry());
            rejectLogin(context, playerId, MessageConfig.server("tokenExpired",
                    "message.authmod.server_token_expired", MessageConfig.Kind.WARNING,
                    info.formattedExpiry()));
            return;
        }
        if (AuthServerConfig.BIND_TOKEN_TO_PLAYER.get()
                && profile != null
                && (info.name() == null || !profile.getName().equalsIgnoreCase(info.name()))) {
            AuthLog.LOGGER.warn("[auth] Handshake account mismatch: player={}, tokenAccount={}",
                    profile.getName(), AuthLog.brief(info.name(), 64));
            rejectLogin(context, playerId, MessageConfig.server("tokenMismatch",
                    "message.authmod.server_token_mismatch", MessageConfig.Kind.ERROR));
            return;
        }
        if (isTokenCached(token, now)) {
            AuthLog.LOGGER.info("[auth] Handshake token accepted from cache: player={}",
                    profile == null ? "unknown" : profile.getName());
            acceptLoginLegacy(context, playerId, token, info);
            return;
        }
        if (!AuthServerConfig.VALIDATE_WITH_API.get()) {
            AuthLog.LOGGER.info("[auth] Handshake token accepted without API validation: player={}",
                    profile == null ? "unknown" : profile.getName());
            acceptLoginLegacy(context, playerId, token, info);
            return;
        }

        String baseUrl = AuthServerConfig.API_BASE_URL.get().trim();
        String endpoint = AuthServerConfig.VALIDATE_ENDPOINT.get().trim();
        int timeoutSeconds = AuthServerConfig.HTTP_TIMEOUT_SECONDS.get();
        AuthLog.LOGGER.debug("[auth] Handshake token validation: endpoint={}",
                ApiEndpoints.join(baseUrl, endpoint));
        validateTokenLimited(baseUrl, endpoint, timeoutSeconds, token).whenComplete((result, error) -> {
            if (error != null) {
                AuthLog.LOGGER.error("[auth] Token validation failed unexpectedly", error);
                context.enqueueWork(() -> onLoginValidation(context, playerId, token, info,
                        new TokenValidator.Result(TokenValidator.Outcome.ERROR,
                                String.valueOf(error), "", "")));
                return;
            }
            context.enqueueWork(() -> onLoginValidation(context, playerId, token, info, result));
        });
    }

    private static void onLoginValidation(IPayloadContext context, @Nullable UUID playerId, String token,
                                          TokenInfo info, TokenValidator.Result result) {
        if (!context.connection().isConnected()) {
            clearConnection(context.connection());
            return;
        }
        switch (result.outcome()) {
            case VALID -> acceptLoginLegacy(context, playerId, token, info);
            case INVALID -> {
                AuthLog.LOGGER.warn("[auth] Handshake token rejected: player={}, code={}, message={}, requestId={}",
                        AuthLog.brief(info.name(), 64), result.errorCode(), AuthLog.brief(result.message(), 200),
                        AuthLog.requestId(result.requestId()));
                rejectLogin(context, playerId, MessageConfig.server("tokenInvalid",
                        "message.authmod.server_token_invalid", MessageConfig.Kind.ERROR));
            }
            case ERROR -> {
                AuthLog.LOGGER.warn("[auth] Handshake token validation error: player={}, message={}, requestId={}",
                        AuthLog.brief(info.name(), 64), AuthLog.brief(result.message(), 200),
                        AuthLog.requestId(result.requestId()));
                if (AuthServerConfig.DISCONNECT_ON_VALIDATION_ERROR.get()) {
                    disconnect(context, MessageConfig.server("validationUnavailable",
                            "message.authmod.server_validation_unavailable", MessageConfig.Kind.WARNING));
                } else {
                    rejectLogin(context, playerId, MessageConfig.server("validationUnavailable",
                            "message.authmod.server_validation_unavailable", MessageConfig.Kind.WARNING));
                }
            }
        }
    }

    private static void acceptLoginLegacy(IPayloadContext context, @Nullable UUID playerId,
                                          String token, TokenInfo info) {
        if (!context.connection().isConnected()) {
            clearConnection(context.connection());
            return;
        }
        if (playerId != null) {
            AuthState.markAuthenticated(playerId);
            rememberLegacySession(playerId, context.connection(), token, info);
        }
        cacheToken(token, info);
        AuthLog.LOGGER.info("[auth] Authenticated (legacy bearer): player={}, {}",
                AuthLog.brief(info.name(), 64), AuthLog.tokenSummary(info));
        finish(context);
    }

    private static void onSessionValidation(ServerPlayer player, String token, TokenInfo info,
                                            TokenValidator.Result result) {
        if (player.isRemoved() || !player.connection.getConnection().isConnected()) {
            return;
        }
        switch (result.outcome()) {
            case VALID -> acceptSessionLegacy(player, token, info);
            case INVALID -> {
                AuthLog.LOGGER.warn("[auth] /log rejected: player={}, code={}, message={}, requestId={}",
                        player.getGameProfile().getName(), result.errorCode(),
                        AuthLog.brief(result.message(), 200), AuthLog.requestId(result.requestId()));
                player.sendSystemMessage(MessageConfig.server("loginFailed", "authmod.auth.login_failed",
                        MessageConfig.Kind.ERROR, detail(result)));
            }
            case ERROR -> {
                AuthLog.LOGGER.warn("[auth] /log validation error: player={}, message={}, requestId={}",
                        player.getGameProfile().getName(), AuthLog.brief(result.message(), 200),
                        AuthLog.requestId(result.requestId()));
                player.sendSystemMessage(MessageConfig.server("loginFailed", "authmod.auth.login_failed",
                        MessageConfig.Kind.ERROR, result.message()));
            }
        }
    }

    private static void acceptSessionLegacy(ServerPlayer player, String token, TokenInfo info) {
        UUID playerId = player.getUUID();
        Connection connection = player.connection.getConnection();
        CONNECTION_PLAYERS.put(connection, playerId);
        AuthState.markAuthenticated(playerId);
        rememberLegacySession(playerId, connection, token, info);
        cacheToken(token, info);
        AuthEnforcement.clearBlindness(player);
        player.sendSystemMessage(MessageConfig.server("loginSuccess", "authmod.auth.login_success",
                MessageConfig.Kind.SUCCESS,
                info.name() == null ? player.getGameProfile().getName() : AuthLog.brief(info.name(), 64)));
        AuthLog.LOGGER.info("[auth] Authenticated via legacy /log: player={}, {}",
                player.getGameProfile().getName(), AuthLog.tokenSummary(info));
    }

    // --- limbo / rejection helpers -------------------------------------------

    private static void rejectUnauthenticated(IPayloadContext context, boolean configuration,
                                              @Nullable UUID playerId, Component reason) {
        if (configuration) {
            rejectLogin(context, playerId, reason);
        } else if (context.player() instanceof ServerPlayer player) {
            player.sendSystemMessage(MessageConfig.server("loginFailed", "authmod.auth.login_failed",
                    MessageConfig.Kind.ERROR, reason.getString()));
        }
    }

    private static void rejectLogin(IPayloadContext context, @Nullable UUID playerId, Component reason) {
        if (!context.connection().isConnected()) {
            clearConnection(context.connection());
            return;
        }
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

    private static void rejectHandshake(IPayloadContext context, boolean configuration, Component reason) {
        if (configuration) {
            disconnect(context, reason);
        } else if (context.player() instanceof ServerPlayer player) {
            player.sendSystemMessage(MessageConfig.server("loginFailed", "authmod.auth.login_failed",
                    MessageConfig.Kind.ERROR, reason.getString()));
        }
    }

    public static void handleAccountHint(AuthAccountHintPayload payload, IPayloadContext context) {
        if (context.player() instanceof ServerPlayer player && AuthServerConfig.ENABLED.get()) {
            AuthState.setAccountHint(player.getUUID(), payload.knownAccount());
            AuthLog.LOGGER.debug("[auth] Account hint updated: player={}, knownAccount={}",
                    player.getGameProfile().getName(), payload.knownAccount());
        }
    }

    // --- helpers / session lifecycle -----------------------------------------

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

    private static String detail(ServerProofValidator.Result result) {
        String message = result.message() == null || result.message().isBlank() ? "invalid proof" : result.message();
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

    private static CompletableFuture<TokenValidator.Result> validateTokenLimited(
            String baseUrl, String endpoint, int timeoutSeconds, String token) {
        if (!VALIDATION_SLOTS.tryAcquire()) {
            return CompletableFuture.completedFuture(new TokenValidator.Result(
                    TokenValidator.Outcome.ERROR, "validation queue is full", "", ""));
        }
        try {
            return TokenValidator.validateAsync(baseUrl, endpoint, timeoutSeconds, token)
                    .whenComplete((result, error) -> VALIDATION_SLOTS.release());
        } catch (RuntimeException e) {
            VALIDATION_SLOTS.release();
            return CompletableFuture.completedFuture(new TokenValidator.Result(
                    TokenValidator.Outcome.ERROR, String.valueOf(e.getMessage()), "", ""));
        }
    }

    private static CompletableFuture<ServerProofValidator.Result> validateServerProofLimited(
            String baseUrl, String endpoint, int timeoutSeconds,
            String serverId, String proof) {
        if (!VALIDATION_SLOTS.tryAcquire()) {
            return CompletableFuture.completedFuture(new ServerProofValidator.Result(
                    ServerProofValidator.Outcome.ERROR, "validation queue is full", "", "",
                    null, null, null, "", ""));
        }
        try {
            return ServerProofValidator.validateAsync(baseUrl, endpoint, timeoutSeconds,
                            serverId, proof)
                    .whenComplete((result, error) -> VALIDATION_SLOTS.release());
        } catch (RuntimeException e) {
            VALIDATION_SLOTS.release();
            return CompletableFuture.completedFuture(new ServerProofValidator.Result(
                    ServerProofValidator.Outcome.ERROR, String.valueOf(e.getMessage()), "", "",
                    null, null, null, "", ""));
        }
    }

    private static void rememberLegacySession(UUID playerId, Connection connection, String token, TokenInfo info) {
        long now = Instant.now().getEpochSecond();
        long nextCheck = nextCheckTime(now, AuthServerConfig.VALIDATION_CACHE_SECONDS.get());
        if (info.hasExpiry()) {
            nextCheck = Math.min(nextCheck, Math.max(now + 1, info.expiresAtEpochSeconds()));
        }
        ACTIVE_SESSIONS.put(playerId, new ActiveSession(
                connection, token, info.expiresAtEpochSeconds(), nextCheck));
    }

    private static void rememberProofSession(UUID playerId, Connection connection) {
        ACTIVE_SESSIONS.put(playerId, new ActiveSession(connection, null, -1L, Long.MAX_VALUE));
    }

    private static long nextCheckTime(long now, int intervalSeconds) {
        if (intervalSeconds <= 0) {
            return Long.MAX_VALUE;
        }
        int maxJitter = Math.min(30, Math.max(0, intervalSeconds / 4));
        int jitter = maxJitter == 0 ? 0 : ThreadLocalRandom.current().nextInt(maxJitter + 1);
        return now + intervalSeconds + jitter;
    }

    private static void revalidateSessions(MinecraftServer server) {
        if (!AuthServerConfig.ENABLED.get()) {
            return;
        }
        long now = Instant.now().getEpochSecond();
        int interval = AuthServerConfig.VALIDATION_CACHE_SECONDS.get();
        boolean apiCheckEnabled = AuthServerConfig.VALIDATE_WITH_API.get() && interval > 0;

        for (ServerPlayer player : server.getPlayerList().getPlayers()) {
            UUID playerId = player.getUUID();
            if (!AuthState.isAuthenticated(playerId)) {
                continue;
            }
            if (!server.isDedicatedServer()
                    && !AuthServerConfig.ENFORCE_ON_INTEGRATED_SERVER.get()
                    && server.isSingleplayerOwner(player.getGameProfile())) {
                // The local singleplayer/LAN host is not gated by default; do not time it out.
                continue;
            }
            ActiveSession session = ACTIVE_SESSIONS.get(playerId);
            if (session == null || session.connection != player.connection.getConnection()) {
                continue;
            }
            if (session.expiresAtEpochSeconds >= 0 && now >= session.expiresAtEpochSeconds) {
                AuthLog.LOGGER.info("[auth] Disconnecting expired session: player={}, expires={}",
                        player.getGameProfile().getName(), Instant.ofEpochSecond(session.expiresAtEpochSeconds));
                disconnectSession(player, session, MessageConfig.server("tokenExpired",
                        "message.authmod.server_token_expired", MessageConfig.Kind.WARNING));
                continue;
            }
            if (session.bearerToken == null
                    || !apiCheckEnabled
                    || now < session.nextCheckAtEpochSeconds
                    || !session.checking.compareAndSet(false, true)) {
                continue;
            }

            String baseUrl = AuthServerConfig.API_BASE_URL.get().trim();
            String endpoint = AuthServerConfig.VALIDATE_ENDPOINT.get().trim();
            int timeoutSeconds = AuthServerConfig.HTTP_TIMEOUT_SECONDS.get();
            validateTokenLimited(baseUrl, endpoint, timeoutSeconds, session.bearerToken).whenComplete((result, error) -> {
                server.execute(() -> onSessionRevalidation(server, playerId, session, result, error, interval));
            });
        }
    }

    private static void onSessionRevalidation(MinecraftServer server, UUID playerId, ActiveSession session,
                                              @Nullable TokenValidator.Result result, @Nullable Throwable error,
                                              int interval) {
        session.checking.set(false);
        ServerPlayer player = server.getPlayerList().getPlayer(playerId);
        if (player == null || ACTIVE_SESSIONS.get(playerId) != session) {
            return;
        }
        long now = Instant.now().getEpochSecond();
        if (error != null || result == null) {
            AuthLog.LOGGER.warn("[auth] Session revalidation failed: player={}, error={}",
                    player.getGameProfile().getName(),
                    error == null ? "-" : AuthLog.brief(error.toString(), 200));
            session.nextCheckAtEpochSeconds = nextCheckTime(now, Math.min(interval, 60));
            return;
        }
        switch (result.outcome()) {
            case VALID -> session.nextCheckAtEpochSeconds = nextCheckTime(now, interval);
            case ERROR -> {
                AuthLog.LOGGER.warn("[auth] Session revalidation error: player={}, message={}, requestId={}",
                        player.getGameProfile().getName(), AuthLog.brief(result.message(), 200),
                        AuthLog.requestId(result.requestId()));
                session.nextCheckAtEpochSeconds = nextCheckTime(now, Math.min(interval, 60));
            }
            case INVALID -> {
                AuthLog.LOGGER.warn("[auth] Session revoked: player={}, code={}, message={}, requestId={}",
                        player.getGameProfile().getName(), result.errorCode(),
                        AuthLog.brief(result.message(), 200), AuthLog.requestId(result.requestId()));
                disconnectSession(player, session, MessageConfig.server("tokenInvalid",
                        "message.authmod.server_token_invalid", MessageConfig.Kind.ERROR));
            }
        }
    }

    private static void disconnectSession(ServerPlayer player, ActiveSession session, Component reason) {
        AuthState.clear(player.getUUID());
        ACTIVE_SESSIONS.remove(player.getUUID(), session);
        player.connection.disconnect(reason);
    }

    // --- legacy validation cache ---------------------------------------------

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
            return token;
        }
    }
}
