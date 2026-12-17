package ru.undermine.authmod.auth;

import java.nio.file.Path;

import javax.annotation.Nullable;

import net.neoforged.fml.loading.FMLPaths;

/**
 * Loads the configured server identity once and logs its public key for registration in the API.
 */
public final class ServerIdentityProvider {
    // Keep the dedicated-server override distinct from launcher's UNDERMINE_SERVER_ID
    // (the selected server id passed into the game client process).
    public static final String ENV_SERVER_ID = "UNDERMINE_AUTH_SERVER_ID";
    private static final Object LOCK = new Object();
    private static volatile ServerIdentity cached;
    private static volatile String cachedServerId = "";

    private ServerIdentityProvider() {
    }

    public static String configuredServerId() {
        String fromEnv = System.getenv(ENV_SERVER_ID);
        if (fromEnv != null && !fromEnv.isBlank()) {
            return fromEnv.trim();
        }
        return AuthServerConfig.SERVER_ID.get().trim();
    }

    public static boolean isProofConfigured() {
        return !configuredServerId().isBlank();
    }

    @Nullable
    public static ServerIdentity getIfConfigured() {
        String serverId = configuredServerId();
        if (serverId.isBlank()) {
            return null;
        }
        if (!isValidServerId(serverId)) {
            AuthLog.LOGGER.error("[auth] Invalid serverId: expected a positive canonical decimal id");
            return null;
        }
        ServerIdentity current = cached;
        if (current != null && serverId.equals(cachedServerId)) {
            return current;
        }
        synchronized (LOCK) {
            if (cached != null && serverId.equals(cachedServerId)) {
                return cached;
            }
            try {
                String configuredFile = AuthServerConfig.SERVER_KEY_FILE.get().trim();
                if (configuredFile.isBlank()) {
                    configuredFile = "authmod-server-key.json";
                }
                Path configDir = FMLPaths.CONFIGDIR.get().toAbsolutePath().normalize();
                Path file = configDir.resolve(configuredFile).normalize();
                ServerIdentity loaded = ServerIdentity.loadOrCreate(file, serverId);
                cached = loaded;
                cachedServerId = serverId;
                AuthLog.LOGGER.info(
                        "[auth] Server proof identity ready: serverId={}, publicKey={}, fingerprint={}, keyFile={}",
                        serverId, loaded.publicKeyBase64Url(), loaded.fingerprint(), file);
                return loaded;
            } catch (Exception e) {
                AuthLog.LOGGER.error("[auth] Could not load server proof identity for serverId={}: {}",
                        serverId, e.toString());
                return null;
            }
        }
    }

    private static boolean isValidServerId(String serverId) {
        if (!serverId.matches("[1-9][0-9]{0,18}")) {
            return false;
        }
        try {
            return Long.parseLong(serverId) > 0;
        } catch (NumberFormatException e) {
            return false;
        }
    }
}
