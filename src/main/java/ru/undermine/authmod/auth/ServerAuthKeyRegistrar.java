package ru.undermine.authmod.auth;

import java.util.concurrent.atomic.AtomicBoolean;

import javax.annotation.Nullable;

/**
 * Uploads the automatically generated server Ed25519 public key to the UnderMine API.
 *
 * <p>The private key never leaves the game server. Registration is authenticated with a
 * shared internal token ({@code X-Internal-Token}), not with a user bearer token.
 */
public final class ServerAuthKeyRegistrar {
    public static final String ENV_REGISTRATION_TOKEN = "UNDERMINE_SERVER_AUTH_TOKEN";
    private static final String ENV_CHAT_TOKEN = "UNDERMINE_CHAT_TOKEN";
    private static final AtomicBoolean IN_FLIGHT = new AtomicBoolean();
    private static final AtomicBoolean TOKEN_WARNING = new AtomicBoolean();

    private ServerAuthKeyRegistrar() {
    }

    /**
     * Starts asynchronous registration when automatic registration is enabled and a
     * shared internal token is available. Failures are logged and never crash the server.
     */
    public static boolean registerIfConfigured(@Nullable ServerIdentity identity) {
        if (identity == null || !AuthServerConfig.AUTO_REGISTER_SERVER_KEY.get()) {
            return false;
        }

        String token = registrationToken();
        if (token.isBlank()) {
            if (TOKEN_WARNING.compareAndSet(false, true)) {
                AuthLog.LOGGER.warn(
                        "[auth] Automatic server public key registration is skipped: set serverKeyRegistrationToken "
                                + "(or {} / {} / chatReportToken) to enable it",
                        ENV_REGISTRATION_TOKEN, ENV_CHAT_TOKEN);
            }
            return false;
        }

        if (!IN_FLIGHT.compareAndSet(false, true)) {
            return false;
        }

        String baseUrl = AuthServerConfig.API_BASE_URL.get().trim();
        String endpoint = AuthServerConfig.REGISTER_SERVER_KEY_ENDPOINT.get().trim();
        int timeoutSeconds = AuthServerConfig.HTTP_TIMEOUT_SECONDS.get();
        AuthApiClient.registerServerAuthKeyAsync(
                        baseUrl,
                        endpoint,
                        timeoutSeconds,
                        token,
                        identity.serverId(),
                        identity.publicKeyBase64Url(),
                        identity.fingerprint())
                .whenComplete((response, error) -> {
                    IN_FLIGHT.set(false);
                    if (error != null) {
                        AuthLog.LOGGER.warn(
                                "[auth] Could not register server public key in API: serverId={}, error={}",
                                AuthLog.brief(identity.serverId(), 64), AuthLog.brief(error.toString(), 200));
                        return;
                    }
                    if (response == null || !response.success()) {
                        String status = response == null ? "no response" : "HTTP " + response.status();
                        String message = response == null ? "-" : response.message();
                        String code = response == null ? "-" : response.errorCode();
                        AuthLog.LOGGER.warn(
                                "[auth] API did not save server public key: serverId={}, status={}, code={}, message={}",
                                AuthLog.brief(identity.serverId(), 64), status,
                                code == null || code.isBlank() ? "-" : code,
                                AuthLog.brief(message, 200));
                        return;
                    }
                    if (!identity.fingerprint().equalsIgnoreCase(response.fingerprint())
                            || !identity.publicKeyBase64Url().equals(response.publicKey())) {
                        AuthLog.LOGGER.error(
                                "[auth] API returned a different server public key: serverId={}, expectedFingerprint={}, savedFingerprint={}",
                                AuthLog.brief(identity.serverId(), 64),
                                AuthLog.brief(identity.fingerprint(), 64),
                                AuthLog.brief(response.fingerprint(), 64));
                        return;
                    }
                    if (!response.active()) {
                        AuthLog.LOGGER.warn(
                                "[auth] Server public key is registered but inactive: serverId={}, fingerprint={}",
                                AuthLog.brief(identity.serverId(), 64),
                                AuthLog.brief(identity.fingerprint(), 64));
                        return;
                    }
                    AuthLog.LOGGER.info(
                            "[auth] Server public key confirmed in API: serverId={}, fingerprint={}, algorithm={}",
                            AuthLog.brief(identity.serverId(), 64),
                            AuthLog.brief(identity.fingerprint(), 64),
                            response.algorithm());
                });
        return true;
    }

    /**
     * Uses the dedicated server-auth token when set, then falls back to the existing
     * shared chat-ingest internal token so current deployments work without a new secret.
     */
    public static String registrationToken() {
        String fromEnv = System.getenv(ENV_REGISTRATION_TOKEN);
        if (fromEnv != null && !fromEnv.isBlank()) {
            return fromEnv.trim();
        }
        String configured = AuthServerConfig.SERVER_KEY_REGISTRATION_TOKEN.get();
        if (configured != null && !configured.isBlank()) {
            return configured.trim();
        }
        String chatEnv = System.getenv(ENV_CHAT_TOKEN);
        if (chatEnv != null && !chatEnv.isBlank()) {
            return chatEnv.trim();
        }
        String chatConfigured = AuthServerConfig.CHAT_REPORT_TOKEN.get();
        return chatConfigured == null ? "" : chatConfigured.trim();
    }
}
