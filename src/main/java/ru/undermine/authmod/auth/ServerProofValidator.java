package ru.undermine.authmod.auth;

import java.util.concurrent.CompletableFuture;

import javax.annotation.Nullable;

import com.google.gson.JsonObject;

/**
 * Server-side redemption of a one-time server proof through the UnderMine API.
 *
 * <p>{@code POST /api/v1.0/auth/server-assertion/validate} with
 * {@code {"serverId", "proof"}}. The API verifies signature, audience, nonce, expiry,
 * account state and consumes the proof jti exactly once.
 */
public final class ServerProofValidator {
    private ServerProofValidator() {
    }

    public enum Outcome {
        VALID, INVALID, ERROR
    }

    public record Result(
            Outcome outcome,
            String message,
            String errorCode,
            String requestId,
            @Nullable String login,
            @Nullable String userId,
            @Nullable String role,
            String nonce,
            String jti) {

        public boolean valid() {
            return outcome == Outcome.VALID;
        }
    }

    public static CompletableFuture<Result> validateAsync(
            String baseUrl, String endpoint, int timeoutSeconds, String serverId, String proof) {
        if (serverId == null || serverId.isBlank() || proof == null || proof.isBlank()) {
            return CompletableFuture.completedFuture(error("Missing serverId or proof"));
        }
        String url = ApiEndpoints.join(baseUrl, endpoint);
        JsonObject payload = new JsonObject();
        payload.addProperty("serverId", serverId);
        payload.addProperty("proof", proof);

        AuthLog.LOGGER.debug("[auth] Server proof validation request: serverId={}, endpoint={}, proofLength={}",
                AuthLog.brief(serverId, 64), url, proof.length());
        return HttpJson.postAsync(url, null, payload.toString(), timeoutSeconds).thenApply(response -> {
            Result result = parse(response.status(), response.body(), proof);
            logResult(serverId, response, result);
            return result;
        });
    }

    static Result parse(int status, String body, @Nullable String proof) {
        boolean success = status >= 200 && status < 300;
        // 429 is a service/rate-limit error; other 4xx responses are proof rejections.
        boolean rejected = status >= 400 && status < 500 && status != 429;
        JsonObject json = HttpJson.parseObject(body);
        String requestId = json == null ? "" : optStringOr(json, "request_id", "requestId", "");

        if (json == null) {
            if (rejected) {
                return new Result(Outcome.INVALID, "HTTP " + status, "", requestId,
                        null, null, null, "", "");
            }
            return error("bad response " + status + snippet(body), requestId);
        }

        String message = optString(json, "message", "Message");
        String error = optString(json, "error", "Error");
        Boolean valid = optBoolean(json, "valid", "Valid");
        if (rejected) {
            return new Result(Outcome.INVALID,
                    message == null || message.isBlank() ? "HTTP " + status : message,
                    error == null ? "" : error, requestId, null, null, null, "", "");
        }
        if (!success) {
            return new Result(Outcome.ERROR,
                    message == null || message.isBlank() ? "HTTP " + status : message,
                    error == null ? "" : error, requestId, null, null, null, "", "");
        }
        if (Boolean.FALSE.equals(valid)) {
            return new Result(Outcome.INVALID,
                    message == null || message.isBlank() ? "Proof rejected" : message,
                    error == null ? "" : error, requestId, null, null, null, "", "");
        }
        if (!Boolean.TRUE.equals(valid)) {
            return error("unexpected proof validation response" + snippet(body), requestId);
        }

        String login = optString(json, "login", "name", "username", "Login", "Name", "Username");
        String userId = optString(json, "userId", "user_id", "UserId", "sub");
        String role = optString(json, "role", "Role");
        String nonce = optString(json, "nonce", "Nonce");
        String jti = optStringOr(json, "jti", "Jti", "");

        if (proof != null && (login == null || userId == null || role == null)) {
            try {
                TokenInfo info = JwtDecoder.decode(proof, "server proof");
                if (login == null) {
                    login = info.name();
                }
                if (userId == null) {
                    userId = info.userId();
                }
                if (role == null) {
                    role = info.role();
                }
            } catch (IllegalArgumentException ignored) {
                // Opaque proof: rely on the validation response claims.
            }
        }
        return new Result(Outcome.VALID,
                message == null ? "" : message,
                error == null ? "" : error,
                requestId, login, userId, role,
                nonce == null ? "" : nonce, jti);
    }

    private static void logResult(String serverId, HttpJson.Response response, Result result) {
        switch (result.outcome()) {
            case VALID -> AuthLog.LOGGER.info(
                    "[auth] Server proof validation: valid, serverId={}, http={}, login={}, requestId={}, durationMs={}",
                    AuthLog.brief(serverId, 64), response.status(), AuthLog.brief(result.login(), 64),
                    AuthLog.requestId(result.requestId()), response.durationMillis());
            case INVALID -> AuthLog.LOGGER.warn(
                    "[auth] Server proof validation: invalid, serverId={}, http={}, code={}, message={}, requestId={}",
                    AuthLog.brief(serverId, 64), response.status(),
                    result.errorCode() == null || result.errorCode().isBlank() ? "-" : result.errorCode(),
                    AuthLog.brief(result.message(), 200), AuthLog.requestId(result.requestId()));
            case ERROR -> AuthLog.LOGGER.warn(
                    "[auth] Server proof validation: error, serverId={}, http={}, message={}, requestId={}",
                    AuthLog.brief(serverId, 64), response.status(), AuthLog.brief(result.message(), 200),
                    AuthLog.requestId(result.requestId()));
        }
    }

    private static Result error(String message) {
        return new Result(Outcome.ERROR, message, "", "", null, null, null, "", "");
    }

    private static Result error(String message, String requestId) {
        return new Result(Outcome.ERROR, message, "", requestId, null, null, null, "", "");
    }

    private static String snippet(String body) {
        if (body == null) {
            return "";
        }
        String trimmed = body.strip();
        if (trimmed.length() > 160) {
            trimmed = trimmed.substring(0, 160) + "...";
        }
        return " (" + trimmed + ")";
    }

    private static Boolean optBoolean(JsonObject json, String... keys) {
        for (String key : keys) {
            if (json.has(key) && json.get(key).isJsonPrimitive()) {
                try {
                    return json.get(key).getAsBoolean();
                } catch (RuntimeException ignored) {
                }
            }
        }
        return null;
    }

    private static String optString(JsonObject json, String... keys) {
        for (String key : keys) {
            if (json.has(key) && json.get(key).isJsonPrimitive()) {
                String value = json.get(key).getAsString();
                if (value != null && !value.isBlank()) {
                    return value;
                }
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
}
