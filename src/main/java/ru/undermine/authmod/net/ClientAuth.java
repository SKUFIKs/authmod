package ru.undermine.authmod.net;

import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.List;

import javax.annotation.Nullable;
import javax.crypto.SecretKey;

import net.minecraft.client.Minecraft;
import net.neoforged.neoforge.network.PacketDistributor;
import net.neoforged.neoforge.network.handling.IPayloadContext;

import ru.undermine.authmod.auth.AuthApiClient;
import ru.undermine.authmod.auth.AuthConfig;
import ru.undermine.authmod.auth.AuthLog;
import ru.undermine.authmod.auth.LauncherTokenProvider;
import ru.undermine.authmod.auth.ServerTrustStore;
import ru.undermine.authmod.client.AccountHints;

/**
 * Client side of the auth flow.
 *
 * <p>For protocol v3 the client exchanges the server's signed challenge for a short-lived
 * server-scoped proof through the UnderMine API and sends only that proof to the server.
 * The user's bearer token never leaves the client ↔ API channel. Legacy v2 handshakes
 * (raw encrypted bearer token) are refused unless explicitly enabled in the client config.
 */
public final class ClientAuth {
    private static final byte[] EMPTY = new byte[0];
    private static volatile boolean handshakeCompleted;
    @Nullable
    private static volatile SecretKey sessionKey;
    private static volatile int negotiatedProtocolVersion;
    @Nullable
    private static volatile String pendingSessionToken;

    private ClientAuth() {
    }

    public static boolean handshakeCompleted() {
        return handshakeCompleted;
    }

    public static void reset() {
        if (handshakeCompleted || sessionKey != null) {
            AuthLog.LOGGER.debug("[auth] Resetting client auth session (handshake={}, key={})",
                    handshakeCompleted, sessionKey != null);
        }
        handshakeCompleted = false;
        sessionKey = null;
        negotiatedProtocolVersion = 0;
        pendingSessionToken = null;
    }

    public static void onChallenge(AuthChallengePayload challenge, IPayloadContext context) {
        handshakeCompleted = true;
        boolean knownAccount = knownAccountForLocalPlayer();
        int version = challenge.version();
        AuthLog.LOGGER.info("[auth] Server requested authentication: version={}, serverId={}, knownAccount={}",
                version, AuthLog.brief(challenge.serverId(), 64), knownAccount);

        if (version == AuthCrypto.PROTOCOL_VERSION) {
            negotiatedProtocolVersion = version;
            handleProofChallenge(challenge, context, knownAccount);
            return;
        }
        if (version == AuthCrypto.LEGACY_PROTOCOL_VERSION) {
            negotiatedProtocolVersion = version;
            handleLegacyChallenge(challenge, context, knownAccount);
            return;
        }

        AuthLog.LOGGER.warn("[auth] Unsupported auth handshake version {} (expected {})",
                version, AuthCrypto.PROTOCOL_VERSION);
        sendEmptyCredential(context, version, challenge, knownAccount);
    }

    private static void handleLegacyChallenge(AuthChallengePayload challenge, IPayloadContext context,
                                              boolean knownAccount) {
        if (!AuthConfig.SEND_TOKEN_TO_SERVERS.get()) {
            AuthLog.LOGGER.info("[auth] sendTokenToServers=false, sending an empty credential");
            sendEmptyCredential(context, AuthCrypto.LEGACY_PROTOCOL_VERSION, challenge, knownAccount);
            return;
        }
        if (!AuthConfig.ALLOW_LEGACY_BEARER_HANDSHAKE.get()) {
            AuthLog.LOGGER.warn("[auth] Refusing legacy bearer-token handshake; enable allowLegacyBearerHandshake only for trusted old servers");
            sendEmptyCredential(context, AuthCrypto.LEGACY_PROTOCOL_VERSION, challenge, knownAccount);
            return;
        }
        LauncherTokenProvider.Found found = LauncherTokenProvider.find().orElse(null);
        if (found == null) {
            AuthLog.LOGGER.warn("[auth] No token available for the legacy server handshake");
            sendEmptyCredential(context, AuthCrypto.LEGACY_PROTOCOL_VERSION, challenge, knownAccount);
            return;
        }
        AuthLog.LOGGER.warn("[auth] Sending legacy bearer token from {} to the server (encrypted, insecure mode)",
                found.source());
        sendEncryptedCredential(context, AuthCrypto.LEGACY_PROTOCOL_VERSION, challenge, found.token(), knownAccount);
    }

    private static void handleProofChallenge(AuthChallengePayload challenge, IPayloadContext context,
                                             boolean knownAccount) {
        if (!AuthConfig.SEND_TOKEN_TO_SERVERS.get()) {
            AuthLog.LOGGER.info("[auth] sendTokenToServers=false, sending an empty proof");
            sendEmptyCredential(context, AuthCrypto.PROTOCOL_VERSION, challenge, knownAccount);
            return;
        }
        if (challenge.serverId().isBlank()
                || !ServerTrustStore.isValidServerId(challenge.serverId())
                || challenge.serverPublicKey().length == 0
                || challenge.challengeSignature().length == 0) {
            AuthLog.LOGGER.warn("[auth] Server v3 challenge has no signed server identity");
            sendEmptyCredential(context, AuthCrypto.PROTOCOL_VERSION, challenge, knownAccount);
            return;
        }
        String userToken = pendingSessionToken;
        String source;
        pendingSessionToken = null;
        if (userToken != null && !userToken.isBlank()) {
            source = "in-game session";
        } else {
            LauncherTokenProvider.Found found = LauncherTokenProvider.find().orElse(null);
            if (found == null) {
                AuthLog.LOGGER.warn("[auth] No user token available to request a server proof");
                sendEmptyCredential(context, AuthCrypto.PROTOCOL_VERSION, challenge, knownAccount);
                return;
            }
            userToken = found.token();
            source = found.source();
        }
        if (userToken == null || userToken.isBlank()) {
            AuthLog.LOGGER.warn("[auth] No user token available to request a server proof");
            sendEmptyCredential(context, AuthCrypto.PROTOCOL_VERSION, challenge, knownAccount);
            return;
        }
        final String userTokenForRequest = userToken;
        final String tokenSource = source;

        List<ServerTrustStore.TrustedKey> knownKeys = new ArrayList<>(
                ServerTrustStore.environmentKeys(challenge.serverId()));
        knownKeys.addAll(ServerTrustStore.cachedKeys(challenge.serverId()));
        if (verifyServerChallenge(challenge, knownKeys)) {
            requestServerProof(challenge, context, userTokenForRequest, tokenSource, knownAccount);
            return;
        }

        AuthLog.LOGGER.debug("[auth] Challenge key is not in local trust list; fetching active keys for serverId={}",
                AuthLog.brief(challenge.serverId(), 64));
        AuthApiClient.fetchServerAuthKeysAsync(userTokenForRequest, challenge.serverId())
                .whenComplete((keysResponse, error) -> context.enqueueWork(() -> {
                    if (!context.connection().isConnected()) {
                        return;
                    }
                    if (error != null || keysResponse == null || !keysResponse.success()) {
                        String reason = error != null ? error.toString()
                                : keysResponse == null ? "no response"
                                : keysResponse.message();
                        AuthLog.LOGGER.warn("[auth] Could not fetch server auth keys for serverId={}: {}",
                                AuthLog.brief(challenge.serverId(), 64), AuthLog.brief(reason, 200));
                        sendEmptyCredential(context, AuthCrypto.PROTOCOL_VERSION, challenge, knownAccount);
                        return;
                    }
                    List<ServerTrustStore.KeyInput> inputs = keysResponse.keys().stream()
                            .map(key -> new ServerTrustStore.KeyInput(key.publicKey(), key.fingerprint()))
                            .toList();
                    List<ServerTrustStore.TrustedKey> fetched = ServerTrustStore.parseKeys(inputs);
                    ServerTrustStore.cacheKeys(challenge.serverId(), fetched);
                    if (!verifyServerChallenge(challenge, fetched)) {
                        AuthLog.LOGGER.warn("[auth] Server challenge signature or serverId does not match registered keys: serverId={}",
                                AuthLog.brief(challenge.serverId(), 64));
                        sendEmptyCredential(context, AuthCrypto.PROTOCOL_VERSION, challenge, knownAccount);
                        return;
                    }
                    requestServerProof(challenge, context, userTokenForRequest, tokenSource, knownAccount);
                }));
    }

    private static boolean verifyServerChallenge(AuthChallengePayload challenge,
                                                 List<ServerTrustStore.TrustedKey> trustedKeys) {
        return ServerTrustStore.verifyChallenge(
                challenge.serverId(),
                challenge.serverPublicKey(),
                challenge.nonce(),
                challenge.ephemeralPublicKey(),
                challenge.challengeSignature(),
                trustedKeys);
    }

    private static void requestServerProof(AuthChallengePayload challenge, IPayloadContext context,
                                           String userToken, String tokenSource, boolean knownAccount) {
        String fingerprint = ServerTrustStore.fingerprint(challenge.serverPublicKey());
        AuthLog.LOGGER.info("[auth] Requesting server-scoped proof via API for serverId={} (token source: {})",
                AuthLog.brief(challenge.serverId(), 64), tokenSource);
        AuthApiClient.requestServerAssertionAsync(
                        userToken,
                        challenge.serverId(),
                        challenge.nonce(),
                        fingerprint,
                        challenge.ephemeralPublicKey(),
                        challenge.challengeSignature())
                .whenComplete((response, error) -> context.enqueueWork(() -> {
                    if (!context.connection().isConnected()) {
                        return;
                    }
                    if (error != null || response == null || !response.success() || response.proof().isBlank()) {
                        String reason = error != null ? error.toString()
                                : response == null ? "no response"
                                : response.message();
                        AuthLog.LOGGER.warn("[auth] Could not obtain server proof for serverId={}: {}",
                                AuthLog.brief(challenge.serverId(), 64), AuthLog.brief(reason, 200));
                        sendEmptyCredential(context, AuthCrypto.PROTOCOL_VERSION, challenge, knownAccount);
                        return;
                    }
                    sendEncryptedCredential(context, AuthCrypto.PROTOCOL_VERSION, challenge,
                            response.proof(), knownAccount);
                }));
    }

    private static void sendEmptyCredential(IPayloadContext context, int version, AuthChallengePayload challenge,
                                            boolean knownAccount) {
        sendEncryptedCredential(context, version, challenge, "", knownAccount);
    }

    private static void sendEncryptedCredential(IPayloadContext context, int version, AuthChallengePayload challenge,
                                                String credential, boolean knownAccount) {
        try {
            AuthCrypto.EncryptedToken encrypted = AuthCrypto.encryptForServer(
                    challenge.ephemeralPublicKey(), challenge.nonce(), credential);
            sessionKey = encrypted.sessionKey();
            AuthLog.LOGGER.debug("[auth] Handshake encryption done: version={}, credentialBytes={}, ciphertextBytes={}",
                    version, credential.length(), encrypted.ciphertext().length);
            context.reply(new AuthTokenPayload(
                    version,
                    encrypted.clientPublicKey(),
                    encrypted.iv(),
                    encrypted.ciphertext(),
                    knownAccount));
        } catch (GeneralSecurityException | RuntimeException e) {
            AuthLog.LOGGER.error("[auth] Could not encrypt the handshake credential", e);
            try {
                context.reply(new AuthTokenPayload(version, EMPTY, EMPTY, EMPTY, knownAccount));
            } catch (RuntimeException ignored) {
                // The connection may already be gone.
            }
        }
    }

    /**
     * Requests authentication for a newly obtained token (after /log or /reg).
     *
     * @return true when a proof request was sent; false when no secure server session is available
     */
    public static boolean sendSessionToken(String token) {
        if (!AuthConfig.SEND_TOKEN_TO_SERVERS.get()) {
            AuthLog.LOGGER.info("[auth] sendTokenToServers=false, not sending the new token");
            return false;
        }

        if (negotiatedProtocolVersion == AuthCrypto.PROTOCOL_VERSION) {
            if (token == null || token.isBlank()) {
                return false;
            }
            pendingSessionToken = token;
            try {
                PacketDistributor.sendToServer(
                        new AuthSessionChallengeRequestPayload(AuthCrypto.PROTOCOL_VERSION));
                AuthLog.LOGGER.info("[auth] Requested a fresh server challenge for the in-game login proof");
                return true;
            } catch (RuntimeException e) {
                pendingSessionToken = null;
                AuthLog.LOGGER.warn("[auth] Could not request a server challenge: {}", e.toString());
                return false;
            }
        }

        if (negotiatedProtocolVersion != AuthCrypto.LEGACY_PROTOCOL_VERSION) {
            return false;
        }
        if (!AuthConfig.ALLOW_LEGACY_BEARER_HANDSHAKE.get()) {
            AuthLog.LOGGER.warn("[auth] Refusing to send a bearer token to a legacy server");
            return false;
        }

        SecretKey key = sessionKey;
        if (key == null || token == null || token.isBlank()) {
            AuthLog.LOGGER.warn("[auth] Cannot send token to the server: sessionKey={}, tokenPresent={}",
                    key != null, token != null && !token.isBlank());
            return false;
        }

        try {
            AuthCrypto.EncryptedMessage message = AuthCrypto.encryptWithKey(key, token);
            PacketDistributor.sendToServer(new AuthSessionPayload(
                    AuthCrypto.LEGACY_PROTOCOL_VERSION, message.iv(), message.ciphertext()));
            AuthLog.LOGGER.info("[auth] Token sent to the server over the encrypted session channel");
            return true;
        } catch (GeneralSecurityException | RuntimeException e) {
            AuthLog.LOGGER.error("[auth] Could not encrypt the token for the server", e);
            return false;
        }
    }

    public static void sendAccountHint(boolean knownAccount) {
        PacketDistributor.sendToServer(new AuthAccountHintPayload(knownAccount));
    }

    private static boolean knownAccountForLocalPlayer() {
        try {
            return AccountHints.hasAccount(Minecraft.getInstance().getUser().getName());
        } catch (Throwable t) {
            return false;
        }
    }
}
