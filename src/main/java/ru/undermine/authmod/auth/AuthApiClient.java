package ru.undermine.authmod.auth;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;

import javax.annotation.Nullable;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import ru.undermine.authmod.net.AuthCrypto;

/**
 * Client-side /login and /register calls used by the in-game auth screen and the
 * {@code /log} / {@code /reg} commands.
 *
 * <p>The API returns a token only from {@code /login}; {@code /register} just creates
 * the account, so registration transparently logs in afterwards.
 *
 * <p>Passwords and tokens are never logged. Login names, user ids, HTTP status,
 * API error code, request id and a masked device id are safe and useful for support.
 */
public final class AuthApiClient {
    private AuthApiClient() {
    }

    public record AuthResponse(
            boolean success,
            String message,
            String token,
            long userId,
            String login,
            String errorCode,
            int status,
            String requestId,
            int retryAfterSeconds,
            boolean requiresVerification,
            String challengeId,
            String botLink,
            String expiresAt,
            int remainingAttempts) {

        public AuthResponse(boolean success, String message, String token, long userId, String login,
                            String errorCode, int status, String requestId, int retryAfterSeconds) {
            this(success, message, token, userId, login, errorCode, status, requestId, retryAfterSeconds,
                    false, "", "", "", 0);
        }

        public static AuthResponse failure(String message) {
            return new AuthResponse(false, message, "", 0L, "", "", 0, "", 0);
        }

        public boolean hasChallenge() {
            return requiresVerification
                    && challengeId != null && !challengeId.isBlank()
                    && botLink != null && !botLink.isBlank();
        }
    }

    public record ServerAssertionResponse(
            boolean success,
            String proof,
            String message,
            String errorCode,
            int status,
            String requestId) {

        public static ServerAssertionResponse failure(String message) {
            return new ServerAssertionResponse(false, "", message, "", 0, "");
        }
    }

    public record ServerAuthKey(String publicKey, String fingerprint, String algorithm) {
    }

    public record ServerAuthKeysResponse(
            boolean success,
            List<ServerAuthKey> keys,
            String message,
            int status,
            String requestId) {

        public static ServerAuthKeysResponse failure(String message) {
            return new ServerAuthKeysResponse(false, List.of(), message, 0, "");
        }
    }

    public record ServerKeyRegistrationResponse(
            boolean success,
            String publicKey,
            String fingerprint,
            String algorithm,
            boolean active,
            String message,
            String errorCode,
            int status,
            String requestId) {

        public static ServerKeyRegistrationResponse failure(String message) {
            return new ServerKeyRegistrationResponse(false, "", "", "", false,
                    message, "", 0, "");
        }
    }

    /**
     * Client entry point: API URL/endpoints come from the client config/environment.
     */
    public static CompletableFuture<AuthResponse> loginAsync(String login, String password) {
        return loginAsync(ApiEndpoints.baseUrl(), ApiEndpoints.loginEndpoint(), ApiEndpoints.timeoutSeconds(), login, password);
    }

    /**
     * Client entry point: registers the account and logs in on success.
     */
    public static CompletableFuture<AuthResponse> registerAsync(String login, String password, String deviceId) {
        return registerAsync(
                ApiEndpoints.baseUrl(),
                ApiEndpoints.loginEndpoint(),
                ApiEndpoints.registerEndpoint(),
                ApiEndpoints.timeoutSeconds(),
                login, password, deviceId);
    }

    public static CompletableFuture<AuthResponse> loginAsync(String baseUrl, String loginEndpoint, int timeoutSeconds,
                                                             String login, String password) {
        String url = ApiEndpoints.join(baseUrl, loginEndpoint);
        AuthLog.LOGGER.info("[auth] Login attempt: login={}, endpoint={}", login, url);

        JsonObject payload = new JsonObject();
        payload.addProperty("login", login);
        payload.addProperty("password", password);

        return HttpJson.postAsync(url, null, payload.toString(), timeoutSeconds)
                .thenApply(response -> {
                    AuthResponse result = parseLogin(response);
                    logResult("Login", login, null, result);
                    return result;
                });
    }

    public static CompletableFuture<AuthResponse> registerAsync(String baseUrl, String loginEndpoint, String registerEndpoint,
                                                                int timeoutSeconds, String login, String password, String deviceId) {
        String url = ApiEndpoints.join(baseUrl, registerEndpoint);
        AuthLog.LOGGER.info("[auth] Registration attempt: login={}, device={}, endpoint={}",
                login, AuthLog.mask(deviceId), url);

        JsonObject payload = new JsonObject();
        payload.addProperty("login", login);
        payload.addProperty("password", password);
        payload.addProperty("deviceID", deviceId);

        return HttpJson.postAsync(url, null, payload.toString(), timeoutSeconds).thenCompose(response -> {
            AuthResponse registration = parseRegistration(response, login);
            logResult("Registration", login, deviceId, registration);

            if (!registration.success() || registration.requiresVerification()) {
                return CompletableFuture.completedFuture(registration);
            }

            // Older API versions (or a disabled Telegram bot) return no challenge and no
            // token: log in with the freshly created credentials.
            return loginAsync(baseUrl, loginEndpoint, timeoutSeconds, login, password)
                    .thenApply(loginResult -> {
                        if (!loginResult.success()) {
                            AuthLog.LOGGER.warn("[auth] Registration succeeded but automatic login failed: login={}, code={}, http={}",
                                    login, loginResult.errorCode(), loginResult.status());
                        }
                        return loginResult;
                    });
        });
    }

    /** Confirms the Telegram challenge with the 6-digit code from the bot. */
    public static CompletableFuture<AuthResponse> confirmTelegramAsync(String challengeId, String code) {
        return confirmTelegramAsync(ApiEndpoints.baseUrl(), ApiEndpoints.telegramConfirmEndpoint(),
                ApiEndpoints.timeoutSeconds(), challengeId, code);
    }

    public static CompletableFuture<AuthResponse> confirmTelegramAsync(String baseUrl, String confirmEndpoint,
                                                                       int timeoutSeconds, String challengeId, String code) {
        String url = ApiEndpoints.join(baseUrl, confirmEndpoint);
        AuthLog.LOGGER.info("[auth] Telegram confirmation attempt: challenge={}, endpoint={}", challengeId, url);

        JsonObject payload = new JsonObject();
        payload.addProperty("challengeId", challengeId);
        payload.addProperty("code", code);

        return HttpJson.postAsync(url, null, payload.toString(), timeoutSeconds).thenApply(response -> {
            AuthResponse result = parseLogin(response);
            logResult("TelegramConfirm", "-", null, result);
            return result;
        });
    }

    /** Requests a fresh Telegram deep link for an existing challenge. */
    public static CompletableFuture<AuthResponse> resendTelegramAsync(String challengeId) {
        return resendTelegramAsync(ApiEndpoints.baseUrl(), ApiEndpoints.telegramResendEndpoint(),
                ApiEndpoints.timeoutSeconds(), challengeId);
    }

    public static CompletableFuture<AuthResponse> resendTelegramAsync(String baseUrl, String resendEndpoint,
                                                                      int timeoutSeconds, String challengeId) {
        String url = ApiEndpoints.join(baseUrl, resendEndpoint);
        AuthLog.LOGGER.info("[auth] Telegram resend attempt: challenge={}, endpoint={}", challengeId, url);

        JsonObject payload = new JsonObject();
        payload.addProperty("challengeId", challengeId);

        return HttpJson.postAsync(url, null, payload.toString(), timeoutSeconds).thenApply(response -> {
            AuthResponse result = parseChallengeResponse(response);
            logResult("TelegramResend", "-", null, result);
            return result;
        });
    }

    /**
     * Exchanges a signed server challenge for a short-lived server-scoped proof.
     * The user bearer token is sent only to the UnderMine API, never to the game server.
     */
    public static CompletableFuture<ServerAssertionResponse> requestServerAssertionAsync(
            String serverId, byte[] nonce, String serverKeyFingerprint,
            byte[] ephemeralPublicKey, byte[] challengeSignature) {
        return requestServerAssertionAsync(
                currentUserToken(), serverId, nonce, serverKeyFingerprint,
                ephemeralPublicKey, challengeSignature);
    }

    public static CompletableFuture<ServerAssertionResponse> requestServerAssertionAsync(
            @Nullable String bearerToken, String serverId, byte[] nonce, String serverKeyFingerprint,
            byte[] ephemeralPublicKey, byte[] challengeSignature) {
        return requestServerAssertionAsync(
                ApiEndpoints.baseUrl(),
                ApiEndpoints.serverAssertionEndpoint(),
                ApiEndpoints.timeoutSeconds(),
                bearerToken,
                serverId, nonce, serverKeyFingerprint, ephemeralPublicKey, challengeSignature);
    }

    public static CompletableFuture<ServerAssertionResponse> requestServerAssertionAsync(
            String baseUrl, String endpoint, int timeoutSeconds, @Nullable String bearerToken,
            String serverId, byte[] nonce, String serverKeyFingerprint,
            byte[] ephemeralPublicKey, byte[] challengeSignature) {
        if (bearerToken == null || bearerToken.isBlank()) {
            return CompletableFuture.completedFuture(
                    ServerAssertionResponse.failure("No user token is available for the API"));
        }
        String url = ApiEndpoints.join(baseUrl, endpoint);
        AuthLog.LOGGER.info("[auth] Server assertion request: serverId={}, endpoint={}",
                AuthLog.brief(serverId, 64), url);

        JsonObject payload = new JsonObject();
        payload.addProperty("serverId", serverId);
        payload.addProperty("nonce", AuthCrypto.base64Url(nonce));
        payload.addProperty("serverKeyFingerprint", serverKeyFingerprint);
        payload.addProperty("ephemeralPublicKey", AuthCrypto.base64Url(ephemeralPublicKey));
        payload.addProperty("challengeSignature", AuthCrypto.base64Url(challengeSignature));

        return HttpJson.postAsync(url, bearerToken, payload.toString(), timeoutSeconds).thenApply(response -> {
            ServerAssertionResponse result = parseServerAssertion(response);
            logServerAssertion(serverId, result);
            return result;
        });
    }

    /**
     * Fetches the active Ed25519 keys registered for a server so the client can verify
     * the challenge signature locally before requesting a proof.
     */
    public static CompletableFuture<ServerAuthKeysResponse> fetchServerAuthKeysAsync(
            @Nullable String bearerToken, String serverId) {
        String baseUrl = ApiEndpoints.baseUrl();
        String url = ApiEndpoints.serverAuthKeysUrl(baseUrl, serverId);
        AuthLog.LOGGER.debug("[auth] Fetching server auth keys: serverId={}, endpoint={}",
                AuthLog.brief(serverId, 64), url);
        return HttpJson.getAsync(url, bearerToken, ApiEndpoints.timeoutSeconds())
                .thenApply(AuthApiClient::parseServerAuthKeys);
    }

    /**
     * Registers this game server's Ed25519 public key in the UnderMine API. The request is
     * authenticated with the shared server internal token, never with a user bearer token.
     */
    public static CompletableFuture<ServerKeyRegistrationResponse> registerServerAuthKeyAsync(
            String baseUrl, String endpointTemplate, int timeoutSeconds, String internalToken,
            String serverId, String publicKey, String fingerprint) {
        String url = ApiEndpoints.serverKeyRegistrationUrl(baseUrl, endpointTemplate, serverId);
        AuthLog.LOGGER.info("[auth] Server public key registration request: serverId={}, fingerprint={}, endpoint={}",
                AuthLog.brief(serverId, 64), AuthLog.brief(fingerprint, 64), url);

        JsonObject payload = new JsonObject();
        payload.addProperty("publicKey", publicKey);
        payload.addProperty("fingerprint", fingerprint);
        payload.addProperty("label", "authmod-auto");

        return HttpJson.postAsync(url, null, payload.toString(), timeoutSeconds, internalToken)
                .thenApply(response -> {
                    ServerKeyRegistrationResponse result = parseServerKeyRegistration(response);
                    logServerKeyRegistration(serverId, result);
                    return result;
                });
    }

    private static AuthResponse parseRegistration(HttpJson.Response response, String login) {
        if (response.status() == 0) {
            return AuthResponse.failure(response.body());
        }
        if (!response.ok()) {
            return parseFailure(response);
        }

        JsonObject json = HttpJson.parseObject(response.body());
        if (json == null) {
            return AuthResponse.failure("Unexpected response from the auth server.");
        }

        String requestId = optStringOr(json, "request_id", "requestId", "");
        boolean requiresVerification = optBoolean(json, "requiresVerification", "RequiresVerification");
        String challengeId = optStringOr(json, "challengeId", "ChallengeId", "");
        String botLink = optStringOr(json, "botLink", "BotLink", "");
        String expiresAt = optStringOr(json, "expiresAt", "ExpiresAt", "");

        return new AuthResponse(
                true,
                optStringOr(json, "message", "Message", ""),
                "",
                optLong(json, "userId", "UserId"),
                optStringOr(json, "login", "Login", login),
                "",
                response.status(),
                requestId,
                0,
                requiresVerification,
                challengeId,
                botLink,
                expiresAt,
                0);
    }

    private static AuthResponse parseChallengeResponse(HttpJson.Response response) {
        if (response.status() == 0) {
            return AuthResponse.failure(response.body());
        }
        if (!response.ok()) {
            return parseFailure(response);
        }

        JsonObject json = HttpJson.parseObject(response.body());
        if (json == null) {
            return AuthResponse.failure("Unexpected response from the auth server.");
        }

        String challengeId = optStringOr(json, "challengeId", "ChallengeId", "");
        String botLink = optStringOr(json, "botLink", "BotLink", "");
        if (challengeId.isBlank() || botLink.isBlank()) {
            return AuthResponse.failure("The auth server returned an empty Telegram challenge.");
        }

        return new AuthResponse(
                true,
                "",
                "",
                0L,
                "",
                "",
                response.status(),
                optStringOr(json, "request_id", "requestId", ""),
                0,
                true,
                challengeId,
                botLink,
                optStringOr(json, "expiresAt", "ExpiresAt", ""),
                0);
    }

    private static AuthResponse parseLogin(HttpJson.Response response) {
        if (response.status() == 0) {
            return AuthResponse.failure(response.body());
        }
        if (!response.ok()) {
            return parseFailure(response);
        }

        JsonObject json = HttpJson.parseObject(response.body());
        if (json == null) {
            return AuthResponse.failure("Unexpected response from the auth server.");
        }

        String token = optString(json, "token", "Token");
        if (token == null || token.isBlank()) {
            String message = optString(json, "message", "Message");
            return AuthResponse.failure(message == null || message.isBlank() ? "The auth server returned no token." : message);
        }

        String requestId = optStringOr(json, "request_id", "requestId", "");
        return new AuthResponse(
                true,
                optStringOr(json, "message", "Message", ""),
                token,
                optLong(json, "userId", "UserId"),
                optStringOr(json, "login", "Login", ""),
                "",
                response.status(),
                requestId,
                0);
    }

    private static ServerAssertionResponse parseServerAssertion(HttpJson.Response response) {
        if (response.status() == 0) {
            return new ServerAssertionResponse(false, "", response.body(), "", 0, "");
        }
        if (!response.ok()) {
            AuthResponse failure = parseFailure(response);
            return new ServerAssertionResponse(false, "", failure.message(), failure.errorCode(),
                    response.status(), failure.requestId());
        }
        JsonObject json = HttpJson.parseObject(response.body());
        if (json == null) {
            return new ServerAssertionResponse(false, "", "Unexpected response from the auth server.",
                    "", response.status(), "");
        }
        String proof = optString(json, "proof", "assertion", "serverProof", "Proof", "Assertion", "ServerProof");
        String requestId = optStringOr(json, "request_id", "requestId", "");
        if (proof == null || proof.isBlank()) {
            String message = optString(json, "message", "Message");
            return new ServerAssertionResponse(false, "",
                    message == null || message.isBlank() ? "The auth server returned no server proof." : message,
                    optStringOr(json, "error", "Error", ""), response.status(), requestId);
        }
        return new ServerAssertionResponse(true, proof.trim(), "", "", response.status(), requestId);
    }

    private static ServerAuthKeysResponse parseServerAuthKeys(HttpJson.Response response) {
        if (response.status() == 0) {
            return new ServerAuthKeysResponse(false, List.of(), response.body(), 0, "");
        }
        if (!response.ok()) {
            AuthResponse failure = parseFailure(response);
            return new ServerAuthKeysResponse(false, List.of(), failure.message(),
                    response.status(), failure.requestId());
        }
        JsonObject json = HttpJson.parseObject(response.body());
        if (json == null || !json.has("keys") || !json.get("keys").isJsonArray()) {
            return new ServerAuthKeysResponse(false, List.of(),
                    "Unexpected server auth keys response.", response.status(), "");
        }
        List<ServerAuthKey> keys = new ArrayList<>();
        for (JsonElement element : json.getAsJsonArray("keys")) {
            if (!element.isJsonObject()) {
                continue;
            }
            JsonObject key = element.getAsJsonObject();
            String publicKey = optString(key, "publicKey", "PublicKey");
            String fingerprint = optString(key, "fingerprint", "Fingerprint");
            if (publicKey == null || publicKey.isBlank() || fingerprint == null || fingerprint.isBlank()) {
                continue;
            }
            String algorithm = optString(key, "algorithm", "Algorithm");
            keys.add(new ServerAuthKey(publicKey.trim(), fingerprint.trim(),
                    algorithm == null ? "Ed25519" : algorithm));
        }
        if (keys.isEmpty()) {
            return new ServerAuthKeysResponse(false, List.of(),
                    "The server has no active auth keys.", response.status(),
                    optStringOr(json, "request_id", "requestId", ""));
        }
        return new ServerAuthKeysResponse(true, List.copyOf(keys), "", response.status(),
                optStringOr(json, "request_id", "requestId", ""));
    }

    private static ServerKeyRegistrationResponse parseServerKeyRegistration(HttpJson.Response response) {
        if (response.status() == 0) {
            return new ServerKeyRegistrationResponse(false, "", "", "", false,
                    response.body(), "", 0, "");
        }
        if (!response.ok()) {
            AuthResponse failure = parseFailure(response);
            return new ServerKeyRegistrationResponse(false, "", "", "", false,
                    failure.message(), failure.errorCode(), response.status(), failure.requestId());
        }
        JsonObject json = HttpJson.parseObject(response.body());
        if (json == null) {
            return new ServerKeyRegistrationResponse(false, "", "", "", false,
                    "Unexpected server auth key registration response.", "", response.status(), "");
        }
        String publicKey = optString(json, "publicKey", "PublicKey");
        String fingerprint = optString(json, "fingerprint", "Fingerprint");
        String algorithm = optString(json, "algorithm", "Algorithm");
        if (publicKey == null || publicKey.isBlank() || fingerprint == null || fingerprint.isBlank()) {
            return new ServerKeyRegistrationResponse(false, "", "", "", false,
                    "The auth server returned no saved public key.", "", response.status(),
                    optStringOr(json, "request_id", "requestId", ""));
        }
        boolean active = !json.has("isActive") && !json.has("IsActive")
                || optBoolean(json, "isActive", "IsActive");
        return new ServerKeyRegistrationResponse(
                true,
                publicKey.trim(),
                fingerprint.trim(),
                algorithm == null || algorithm.isBlank() ? "Ed25519" : algorithm.trim(),
                active,
                optStringOr(json, "message", "Message", ""),
                "",
                response.status(),
                optStringOr(json, "request_id", "requestId", ""));
    }

    private static void logServerAssertion(String serverId, ServerAssertionResponse response) {
        if (response.success()) {
            AuthLog.LOGGER.info("[auth] Server assertion OK: serverId={}, http={}, requestId={}, proofLength={}",
                    AuthLog.brief(serverId, 64), response.status(), AuthLog.requestId(response.requestId()),
                    response.proof().length());
        } else {
            AuthLog.LOGGER.warn("[auth] Server assertion failed: serverId={}, http={}, code={}, message={}, requestId={}",
                    AuthLog.brief(serverId, 64), response.status(),
                    response.errorCode() == null || response.errorCode().isBlank() ? "-" : response.errorCode(),
                    AuthLog.brief(response.message(), 200), AuthLog.requestId(response.requestId()));
        }
    }

    private static void logServerKeyRegistration(String serverId, ServerKeyRegistrationResponse response) {
        if (response.success()) {
            AuthLog.LOGGER.info("[auth] Server public key registration OK: serverId={}, fingerprint={}, active={}, http={}",
                    AuthLog.brief(serverId, 64), AuthLog.brief(response.fingerprint(), 64),
                    response.active(), response.status());
        } else {
            AuthLog.LOGGER.warn("[auth] Server public key registration failed: serverId={}, http={}, code={}, message={}, requestId={}",
                    AuthLog.brief(serverId, 64), response.status(),
                    response.errorCode() == null || response.errorCode().isBlank() ? "-" : response.errorCode(),
                    AuthLog.brief(response.message(), 200), AuthLog.requestId(response.requestId()));
        }
    }

    @Nullable
    private static String currentUserToken() {
        return LauncherTokenProvider.find().map(LauncherTokenProvider.Found::token).orElse(null);
    }

    private static AuthResponse parseFailure(HttpJson.Response response) {
        JsonObject json = HttpJson.parseObject(response.body());
        String message = json == null ? null : optString(json, "message", "Message");
        String error = json == null ? null : optString(json, "error", "Error");
        String requestId = json == null ? "" : optStringOr(json, "request_id", "requestId", "");
        int retryAfter = json == null ? 0 : Math.max(0, optInt(json, "retry_after", "retryAfter"));
        if (retryAfter == 0) {
            retryAfter = parseRetryAfter(response.retryAfter());
        }

        if (message == null || message.isBlank()) {
            message = switch (response.status()) {
                case 0 -> "Auth server is unreachable.";
                case 400 -> "Invalid request.";
                case 401 -> "Invalid username or password.";
                case 403 -> "This account is banned.";
                case 409 -> "This username is already taken.";
                case 429 -> "Too many attempts. Try again later.";
                default -> "Auth server error (HTTP " + response.status() + ").";
            };
        }

        boolean requiresVerification = "TELEGRAM_NOT_VERIFIED".equalsIgnoreCase(error)
                || (json != null && optBoolean(json, "requiresVerification", "RequiresVerification"));
        String challengeId = json == null ? "" : optStringOr(json, "challengeId", "ChallengeId", "");
        String botLink = json == null ? "" : optStringOr(json, "botLink", "BotLink", "");
        String expiresAt = json == null ? "" : optStringOr(json, "expiresAt", "ExpiresAt", "");
        int remainingAttempts = json == null ? 0 : Math.max(0, optInt(json, "remainingAttempts", "RemainingAttempts"));

        return new AuthResponse(false, message, "", 0L, "", error == null ? "" : error,
                response.status(), requestId, retryAfter,
                requiresVerification, challengeId, botLink, expiresAt, remainingAttempts);
    }

    private static void logResult(String operation, String login, @Nullable String deviceId, AuthResponse response) {
        String device = deviceId == null ? "-" : AuthLog.mask(deviceId);
        if (response.success()) {
            AuthLog.LOGGER.info("[auth] {} OK: login={}, device={}, userId={}, http={}, requestId={}, requiresVerification={}, challenge={}",
                    operation, login, device, response.userId(), response.status(),
                    AuthLog.requestId(response.requestId()),
                    response.requiresVerification(),
                    AuthLog.brief(response.challengeId(), 36));
        } else {
            AuthLog.LOGGER.warn("[auth] {} failed: login={}, device={}, http={}, code={}, message={}, requestId={}, retryAfter={}",
                    operation, login, device, response.status(),
                    response.errorCode() == null || response.errorCode().isBlank() ? "-" : response.errorCode(),
                    AuthLog.brief(response.message(), 200),
                    AuthLog.requestId(response.requestId()),
                    response.retryAfterSeconds());
        }
    }

    private static int parseRetryAfter(String value) {
        if (value == null || value.isBlank()) {
            return 0;
        }
        try {
            return (int) Math.max(0, Long.parseLong(value.trim()));
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static String optString(JsonObject json, String... keys) {
        for (String key : keys) {
            if (json.has(key) && json.get(key).isJsonPrimitive()) {
                return json.get(key).getAsString();
            }
        }
        return null;
    }

    private static String optStringOr(JsonObject json, String key, String fallback) {
        String value = optString(json, key);
        return value == null ? fallback : value;
    }

    private static String optStringOr(JsonObject json, String a, String b, String fallback) {
        String value = optString(json, a, b);
        return value == null ? fallback : value;
    }

    private static long optLong(JsonObject json, String... keys) {
        for (String key : keys) {
            if (json.has(key) && json.get(key).isJsonPrimitive()) {
                try {
                    return json.get(key).getAsLong();
                } catch (RuntimeException ignored) {
                }
            }
        }
        return 0L;
    }

    private static int optInt(JsonObject json, String... keys) {
        for (String key : keys) {
            if (json.has(key) && json.get(key).isJsonPrimitive()) {
                try {
                    return json.get(key).getAsInt();
                } catch (RuntimeException ignored) {
                }
            }
        }
        return 0;
    }

    private static boolean optBoolean(JsonObject json, String... keys) {
        for (String key : keys) {
            if (json.has(key) && json.get(key).isJsonPrimitive()) {
                try {
                    return json.get(key).getAsBoolean();
                } catch (RuntimeException ignored) {
                }
            }
        }
        return false;
    }

    /** Exposed for tests: parses a raw login response body. */
    public static AuthResponse parseLoginResponse(int status, String body) {
        return parseLogin(new HttpJson.Response(status, body));
    }

    /** Exposed for tests: parses a raw registration response body. */
    public static AuthResponse parseRegistrationResponse(int status, String body) {
        return parseRegistration(new HttpJson.Response(status, body), "test");
    }

    /** Exposed for tests: parses a raw resend/challenge response body. */
    public static AuthResponse parseChallengeResponse(int status, String body) {
        return parseChallengeResponse(new HttpJson.Response(status, body));
    }

    /** Exposed for tests: parses a raw server-assertion response body. */
    public static ServerAssertionResponse parseServerAssertionResponse(int status, String body) {
        return parseServerAssertion(new HttpJson.Response(status, body));
    }

    public static ServerAuthKeysResponse parseServerAuthKeysResponse(int status, String body) {
        return parseServerAuthKeys(new HttpJson.Response(status, body));
    }

    /** Exposed for tests: parses a raw server auth key registration response body. */
    public static ServerKeyRegistrationResponse parseServerKeyRegistrationResponse(int status, String body) {
        return parseServerKeyRegistration(new HttpJson.Response(status, body));
    }
}
