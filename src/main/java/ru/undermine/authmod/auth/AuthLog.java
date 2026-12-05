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
        return value == null || value.isBlank() ? "-" : value;
    }

    public static String brief(@Nullable String value, int maxLength) {
        if (value == null) {
            return "-";
        }
        String trimmed = value.strip();
        if (trimmed.length() <= maxLength) {
            return trimmed;
        }
        return trimmed.substring(0, maxLength) + "…";
    }

    public static String tokenSummary(@Nullable TokenInfo info) {
        if (info == null) {
            return "token=<none>";
        }
        return "name=" + (info.name() == null ? "-" : info.name())
                + " userId=" + (info.userId() == null ? "-" : info.userId())
                + " role=" + (info.role() == null ? "-" : info.role())
                + " expires=" + info.formattedExpiry();
    }
}
