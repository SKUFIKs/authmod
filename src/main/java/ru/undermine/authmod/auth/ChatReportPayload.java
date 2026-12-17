package ru.undermine.authmod.auth;

import javax.annotation.Nullable;

import com.google.gson.JsonObject;

/**
 * JSON payload posted by the server-side chat reporter. Kept pure (no Minecraft classes)
 * so it can be unit tested without a NeoForge runtime.
 */
public final class ChatReportPayload {
    private ChatReportPayload() {
    }

    public static JsonObject build(long serverId, @Nullable String playerUuid, String playerName,
                                   String message, long sentAtEpochMillis) {
        JsonObject payload = new JsonObject();
        payload.addProperty("serverId", serverId);
        if (playerUuid != null && !playerUuid.isBlank()) {
            payload.addProperty("playerUuid", playerUuid);
        }
        payload.addProperty("playerName", playerName);
        payload.addProperty("message", message);
        payload.addProperty("sentAt", sentAtEpochMillis);
        return payload;
    }
}
