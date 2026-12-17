package ru.undermine.authmod.auth;

import javax.annotation.Nullable;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Central logger and log-safety helpers for auth events.
 *
 * <p>Secrets (passwords, bearer tokens) are never passed to the logger. Device ids and
 * request ids are shortened/masked so logs can be correlated without leaking credentials.
 */
public final class AuthLog {
    /** Logger name is stable and easy to grep in latest.log / debug.log. */
    public static final Logger LOGGER = LoggerFactory.getLogger("authmod");

    private AuthLog() {
    }

    public static String mask(@Nullable String value) {
        return GlobalStorage.mask(value);
    }

    public static String requestId(@Nullable String value) {
        return value == null || value.isBlank() ? "-" : brief(value, 128);
    }

    public static String brief(@Nullable String value, int maxLength) {
        if (value == null) {
            return "-";
        }
        String trimmed = value.strip();
        StringBuilder sanitized = new StringBuilder(Math.min(trimmed.length(), Math.max(1, maxLength) + 1));
        for (int i = 0; i < trimmed.length() && sanitized.length() <= maxLength; i++) {
            char c = trimmed.charAt(i);
            sanitized.append(Character.isISOControl(c) || c == '\u2028' || c == '\u2029' ? ' ' : c);
        }
        if (sanitized.length() > maxLength) {
            return sanitized.substring(0, maxLength) + "…";
        }
        return sanitized.toString();
    }

    public static String tokenSummary(@Nullable TokenInfo info) {
        if (info == null) {
            return "token=<none>";
        }
        return "name=" + brief(info.name(), 64)
                + " userId=" + brief(info.userId(), 64)
                + " role=" + brief(info.role(), 64)
                + " expires=" + info.formattedExpiry();
    }
}
