package ru.undermine.authmod.auth;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

import javax.annotation.Nullable;

/**
 * Per-user (not per-game-instance) storage and OS identifiers.
 *
 * <p>The launcher stores its device id in {@code <AppData>/UnderMine} and derives it from
 * the OS machine id. The mod uses exactly the same directory and hashing so that one
 * physical device has one device id, no matter how many Prism/Minecraft instances exist.
 */
public final class GlobalStorage {
    private static final String APP_NAME = "UnderMine";
    private static final String DEVICE_FILE = "device-id";
    private static volatile Path directory;

    private GlobalStorage() {
    }

    public static Path directory() {
        Path current = directory;
        if (current != null) {
            return current;
        }

        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        String home = System.getProperty("user.home", ".");
        Path path;
        if (os.contains("win")) {
            String appData = System.getenv("APPDATA");
            path = Path.of(appData == null || appData.isBlank() ? home : appData, APP_NAME);
        } else if (os.contains("mac")) {
            path = Path.of(home, "Library", "Application Support", APP_NAME);
        } else {
            path = Path.of(home, ".config", APP_NAME);
        }

        try {
            Files.createDirectories(path);
        } catch (IOException ignored) {
            // Keep going: read-only setups can still fall back to an in-memory id.
        }

        directory = path;
        return path;
    }

    public static Path file(String name) {
        return directory().resolve(name);
    }

    /**
     * Reads the OS machine id used by the launcher:
     * Windows MachineGuid, Linux /etc/machine-id, macOS IOPlatformUUID.
     *
     * @return the raw id or {@code null} when it cannot be read
     */
    @Nullable
    public static String machineId() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        try {
            if (os.contains("win")) {
                String systemRoot = System.getenv("SystemRoot");
                Path regPath = systemRoot == null || systemRoot.isBlank()
                        ? null
                        : Path.of(systemRoot, "System32", "reg.exe");
                String reg = regPath != null && Files.isRegularFile(regPath) ? regPath.toString() : "reg";
                String output = command(reg, "query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid");
                if (output != null) {
                    for (String line : output.split("\\R")) {
                        if (line.toLowerCase(Locale.ROOT).contains("machineguid")) {
                            String[] parts = line.trim().split("\\s+");
                            String value = parts[parts.length - 1].trim().replace("\"", "");
                            if (!value.isBlank()) {
                                return value;
                            }
                        }
                    }
                }
            } else if (os.contains("mac")) {
                Path ioregPath = Path.of("/usr/sbin/ioreg");
                String ioreg = Files.isRegularFile(ioregPath) ? ioregPath.toString() : "ioreg";
                String output = command(ioreg, "-rd1", "-c", "IOPlatformExpertDevice");
                if (output != null) {
                    for (String line : output.split("\\R")) {
                        if (line.contains("IOPlatformUUID")) {
                            String[] parts = line.split("=", 2);
                            if (parts.length == 2) {
                                String value = parts[1].trim().replace("\"", "");
                                if (!value.isBlank()) {
                                    return value;
                                }
                            }
                        }
                    }
                }
            } else {
                for (String path : new String[]{"/etc/machine-id", "/var/lib/dbus/machine-id"}) {
                    Path file = Path.of(path);
                    if (Files.isRegularFile(file)) {
                        String value = Files.readString(file, StandardCharsets.UTF_8).trim();
                        if (!value.isBlank()) {
                            return value;
                        }
                    }
                }
            }
        } catch (Exception ignored) {
            // Fall back to the persisted device id.
        }
        return null;
    }

    /**
     * Same algorithm as the launcher: SHA-256 of the raw id, lower-case hex.
     */
    public static String sha256Hex(String raw) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(raw.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            // SHA-256 is mandatory for every supported JVM.
            throw new IllegalStateException(e);
        }
    }

    /**
     * Persisted random fallback shared by the launcher and every game instance.
     */
    public static String storedDeviceRawId() {
        Path path = file(DEVICE_FILE);
        try {
            if (Files.isRegularFile(path)) {
                String value = Files.readString(path, StandardCharsets.UTF_8).trim();
                if (!value.isBlank()) {
                    return value;
                }
            }
            String value = java.util.UUID.randomUUID().toString().replace("-", "");
            Files.writeString(path, value, StandardCharsets.UTF_8);
            return value;
        } catch (IOException e) {
            return java.util.UUID.randomUUID().toString().replace("-", "");
        }
    }

    /**
     * Log-safe representation: enough to correlate two log lines, not enough to reuse.
     */
    public static String mask(String value) {
        if (value == null || value.isBlank()) {
            return "none";
        }
        if (value.length() <= 8) {
            return "***";
        }
        return value.substring(0, 8) + "…(" + value.length() + ")";
    }

    @Nullable
    private static String command(String... command) throws IOException, InterruptedException {
        Process process = new ProcessBuilder(command)
                .redirectErrorStream(true)
                .start();
        try {
            if (!process.waitFor(3, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                return null;
            }
            return new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        } finally {
            if (process.isAlive()) {
                process.destroyForcibly();
            }
        }
    }
}
