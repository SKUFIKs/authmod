package ru.undermine.authmod.auth;

import java.util.regex.Pattern;
import javax.annotation.Nullable;

import ru.undermine.authmod.auth.AuthLog;

/**
 * Stable id sent as {@code deviceID} when registering from the game.
 *
 * <p>Precedence:
 * <ol>
 *   <li>{@code UNDERMINE_DEVICE_ID} (passed by the launcher);</li>
 *   <li>OS machine id hashed with SHA-256 (the same algorithm and value as the launcher);</li>
 *   <li>a random id stored in {@code <AppData>/UnderMine/device-id} (also shared with the
 *       launcher), hashed the same way.</li>
 * </ol>
 *
 * <p>This is machine-wide: creating a new Prism/Minecraft instance no longer produces a
 * new device id, so the API's per-device account limit cannot be bypassed by copying
 * instances.
 */
public final class DeviceIdProvider {
    /** The launcher can pass its own hashed device id through this variable. */
    public static final String ENV_DEVICE_ID = "UNDERMINE_DEVICE_ID";

    private static final Pattern VALID = Pattern.compile("^[A-Za-z0-9._:-]{16,128}$");
    private static volatile Info cached;

    private DeviceIdProvider() {
    }

    public record Info(String id, String source) {
    }

    public static synchronized Info info() {
        Info current = cached;
        if (current != null) {
            return current;
        }

        String fromLauncher = System.getenv(ENV_DEVICE_ID);
        if (fromLauncher != null && !fromLauncher.isBlank()) {
            String value = fromLauncher.trim();
            if (VALID.matcher(value).matches()) {
                current = new Info(value, "launcher env " + ENV_DEVICE_ID);
                cached = current;
                AuthLog.LOGGER.info("[auth] Device ID: {} (source: {})", GlobalStorage.mask(current.id()), current.source());
                return current;
            }
            AuthLog.LOGGER.warn("[auth] Ignoring invalid {}: expected 16–128 chars [A-Za-z0-9._:-], got {} chars",
                    ENV_DEVICE_ID, value.length());
        }

        String machineId = GlobalStorage.machineId();
        if (machineId != null && !machineId.isBlank()) {
            current = new Info(GlobalStorage.sha256Hex(machineId), "OS machine id");
        } else {
            String raw = GlobalStorage.storedDeviceRawId();
            current = new Info(GlobalStorage.sha256Hex(raw), "stored device file " + GlobalStorage.file("device-id"));
        }

        cached = current;
        AuthLog.LOGGER.info("[auth] Device ID: {} (source: {})", GlobalStorage.mask(current.id()), current.source());
        return current;
    }

    public static String get() {
        return info().id();
    }

    public static boolean isValid(@Nullable String value) {
        return value != null && VALID.matcher(value.trim()).matches();
    }

    public static String describe(@Nullable String deviceId) {
        return GlobalStorage.mask(deviceId);
    }
}
