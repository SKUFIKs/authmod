package ru.undermine.authmod.client;

import java.util.Locale;

import net.minecraft.network.chat.Component;

import ru.undermine.authmod.auth.AuthApiClient;
import ru.undermine.authmod.auth.MessageConfig;

/**
 * Turns API error codes into short, human-readable chat messages.
 * Technical details (HTTP status, request id, raw API text) stay in the log.
 * Texts and colors can be overridden in {@code config/authmod-messages.json}.
 */
public final class AuthMessages {
    private AuthMessages() {
    }

    public static Component error(AuthApiClient.AuthResponse response) {
        if (response == null) {
            return MessageConfig.client("errorUnknown", "authmod.auth.error.unknown", MessageConfig.Kind.ERROR);
        }

        String code = response.errorCode() == null ? "" : response.errorCode().toUpperCase(Locale.ROOT);
        return switch (code) {
            case "TELEGRAM_NOT_VERIFIED" -> MessageConfig.client("errorTelegramRequired",
                    "authmod.auth.error.telegram_required", MessageConfig.Kind.WARNING);
            case "INVALID_CODE" -> response.remainingAttempts() > 0
                    ? MessageConfig.client("errorInvalidCodeAttempts", "authmod.auth.error.invalid_code_attempts",
                            MessageConfig.Kind.ERROR, response.remainingAttempts())
                    : MessageConfig.client("errorInvalidCode", "authmod.auth.error.invalid_code",
                            MessageConfig.Kind.ERROR);
            case "CODE_EXPIRED", "CHALLENGE_EXPIRED", "CHALLENGE_NOT_FOUND" ->
                    MessageConfig.client("errorCodeExpired", "authmod.auth.error.code_expired",
                            MessageConfig.Kind.ERROR);
            case "TOO_MANY_ATTEMPTS" -> MessageConfig.client("errorTooManyAttempts",
                    "authmod.auth.error.too_many_attempts", MessageConfig.Kind.ERROR);
            case "RESEND_COOLDOWN" -> response.retryAfterSeconds() > 0
                    ? MessageConfig.client("errorResendCooldownSeconds", "authmod.auth.error.resend_cooldown_seconds",
                            MessageConfig.Kind.WARNING, response.retryAfterSeconds())
                    : MessageConfig.client("errorResendCooldown", "authmod.auth.error.resend_cooldown",
                            MessageConfig.Kind.WARNING);
            case "TELEGRAM_ALREADY_LINKED" -> MessageConfig.client("errorTelegramLinked",
                    "authmod.auth.error.telegram_linked", MessageConfig.Kind.ERROR);
            case "ACCOUNT_ALREADY_LINKED" -> MessageConfig.client("errorAccountLinked",
                    "authmod.auth.error.account_linked", MessageConfig.Kind.ERROR);
            case "USERNAME_TAKEN" -> MessageConfig.client("errorUsernameTaken",
                    "authmod.auth.error.username_taken", MessageConfig.Kind.ERROR);
            case "DEVICE_LIMIT" -> MessageConfig.client("errorDeviceLimit",
                    "authmod.auth.error.device_limit", MessageConfig.Kind.ERROR);
            case "IP_LIMIT" -> MessageConfig.client("errorIpLimit",
                    "authmod.auth.error.ip_limit", MessageConfig.Kind.ERROR);
            case "RATE_LIMITED" -> rateLimited(response);
            case "WEAK_PASSWORD" -> MessageConfig.client("errorWeakPassword",
                    "authmod.auth.error.weak_password", MessageConfig.Kind.ERROR);
            case "INVALID_DEVICE_ID" -> MessageConfig.client("errorDeviceId",
                    "authmod.auth.error.device_id", MessageConfig.Kind.ERROR);
            case "ACCOUNT_BANNED", "TOKEN_REVOKED", "ROLE_CHANGED", "USER_NOT_FOUND" ->
                    literalOr(response.message());
            default -> {
                if (response.status() == 0) {
                    yield MessageConfig.client("errorNetwork", "authmod.auth.error.network", MessageConfig.Kind.ERROR);
                }
                if (response.status() == 401) {
                    yield MessageConfig.client("errorCredentials", "authmod.auth.error.credentials", MessageConfig.Kind.ERROR);
                }
                if (response.status() == 429) {
                    yield rateLimited(response);
                }
                yield literalOr(response.message());
            }
        };
    }

    private static Component rateLimited(AuthApiClient.AuthResponse response) {
        int retry = Math.max(0, response.retryAfterSeconds());
        return retry > 0
                ? MessageConfig.client("errorRateLimitedSeconds", "authmod.auth.error.rate_limited_seconds",
                        MessageConfig.Kind.WARNING, retry)
                : MessageConfig.client("errorRateLimited", "authmod.auth.error.rate_limited",
                        MessageConfig.Kind.WARNING);
    }

    private static Component literalOr(String message) {
        if (message == null || message.isBlank()) {
            return MessageConfig.client("errorUnknown", "authmod.auth.error.unknown", MessageConfig.Kind.ERROR);
        }
        return MessageConfig.literal(message, MessageConfig.Kind.ERROR);
    }
}
