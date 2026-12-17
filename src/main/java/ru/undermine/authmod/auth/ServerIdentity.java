package ru.undermine.authmod.auth;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.Set;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ru.undermine.authmod.net.AuthCrypto;

/**
 * Persistent Ed25519 identity of an UnderMine game server.
 *
 * <p>The private key never leaves the server. It signs each handshake challenge so a
 * malicious server cannot claim another registered server id. The API must have the
 * matching public key registered for {@link #serverId()}.
 */
public final class ServerIdentity {
    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();
    private static final String ALGORITHM = "Ed25519";
    private final String serverId;
    private final KeyPair keyPair;
    private final byte[] rawPublicKey;
    private final String publicKeyBase64Url;
    private final String fingerprint;

    private ServerIdentity(String serverId, KeyPair keyPair) {
        this.serverId = serverId;
        this.keyPair = keyPair;
        this.rawPublicKey = AuthCrypto.rawPublicKey(keyPair.getPublic().getEncoded());
        this.publicKeyBase64Url = AuthCrypto.base64Url(rawPublicKey);
        this.fingerprint = fingerprint(rawPublicKey);
    }

    public static ServerIdentity loadOrCreate(Path file, String serverId) throws IOException, GeneralSecurityException {
        if (Files.isRegularFile(file)) {
            return load(file, serverId);
        }
        ServerIdentity created = generate(serverId);
        created.save(file);
        return created;
    }

    static ServerIdentity generate(String serverId) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(ALGORITHM);
        return new ServerIdentity(serverId, generator.generateKeyPair());
    }

    private static ServerIdentity load(Path file, String serverId) throws IOException, GeneralSecurityException {
        JsonObject json;
        try {
            json = JsonParser.parseString(Files.readString(file, StandardCharsets.UTF_8)).getAsJsonObject();
        } catch (RuntimeException e) {
            throw new IOException("Invalid server identity file: " + file, e);
        }
        String publicB64 = optString(json, "publicKey");
        String privateB64 = optString(json, "privateKey");
        if (publicB64 == null || privateB64 == null) {
            throw new IOException("Server identity file is missing publicKey/privateKey: " + file);
        }
        byte[] publicBytes = decodeKey(publicB64, "public key");
        if (publicBytes.length == AuthCrypto.RAW_KEY_LENGTH) {
            publicBytes = AuthCrypto.x509Ed25519FromRaw(publicBytes);
        }
        byte[] privateBytes = decodeKey(privateB64, "private key");
        KeyFactory factory = KeyFactory.getInstance(ALGORITHM);
        PublicKey publicKey = factory.generatePublic(new X509EncodedKeySpec(publicBytes));
        PrivateKey privateKey = factory.generatePrivate(new PKCS8EncodedKeySpec(privateBytes));
        KeyPair keyPair = new KeyPair(publicKey, privateKey);
        verifyKeyPair(keyPair);
        return new ServerIdentity(serverId, keyPair);
    }

    private void save(Path file) throws IOException, GeneralSecurityException {
        Path parent = file.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        JsonObject json = new JsonObject();
        json.addProperty("algorithm", ALGORITHM);
        json.addProperty("publicKey", Base64.getEncoder().encodeToString(keyPair.getPublic().getEncoded()));
        json.addProperty("privateKey", Base64.getEncoder().encodeToString(keyPair.getPrivate().getEncoded()));
        json.addProperty("fingerprint", fingerprint);

        Path tmp = file.resolveSibling(file.getFileName() + ".tmp");
        try {
            writeSecure(tmp, GSON.toJson(json));
            try {
                Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
            }
            restrictPermissions(file);
        } catch (IOException e) {
            try {
                Files.deleteIfExists(tmp);
            } catch (IOException ignored) {
                // Best effort cleanup.
            }
            throw e;
        }
    }

    public String serverId() {
        return serverId;
    }

    public byte[] publicKeyEncoded() {
        return rawPublicKey.clone();
    }

    public String publicKeyBase64Url() {
        return publicKeyBase64Url;
    }

    public String fingerprint() {
        return fingerprint;
    }

    public byte[] signChallenge(byte[] nonce, byte[] ephemeralPublicKeyRaw)
            throws GeneralSecurityException {
        Signature signer = Signature.getInstance(ALGORITHM);
        signer.initSign(keyPair.getPrivate());
        signer.update(challengeMessage(serverId, nonce, ephemeralPublicKeyRaw));
        return signer.sign();
    }

    /**
     * API canonical transcript: UTF8(decimal serverId) || rawNonce(32) || rawEphemeral(32).
     */
    public static byte[] challengeMessage(String serverId, byte[] nonce, byte[] ephemeralPublicKeyRaw) {
        if (nonce == null || nonce.length != AuthCrypto.NONCE_LENGTH) {
            throw new IllegalArgumentException("Challenge nonce must be 32 bytes");
        }
        if (ephemeralPublicKeyRaw == null || ephemeralPublicKeyRaw.length != AuthCrypto.RAW_KEY_LENGTH) {
            throw new IllegalArgumentException("Ephemeral public key must be 32 raw bytes");
        }
        byte[] idBytes = serverId.getBytes(StandardCharsets.UTF_8);
        byte[] transcript = new byte[idBytes.length + nonce.length + ephemeralPublicKeyRaw.length];
        System.arraycopy(idBytes, 0, transcript, 0, idBytes.length);
        System.arraycopy(nonce, 0, transcript, idBytes.length, nonce.length);
        System.arraycopy(ephemeralPublicKeyRaw, 0, transcript,
                idBytes.length + nonce.length, ephemeralPublicKeyRaw.length);
        return transcript;
    }

    static boolean verifyChallenge(byte[] serverPublicKeyRaw, String serverId, byte[] nonce,
                                   byte[] ephemeralPublicKeyRaw, byte[] signature) throws GeneralSecurityException {
        byte[] serverPublicKeyX509 = serverPublicKeyRaw.length == AuthCrypto.RAW_KEY_LENGTH
                ? AuthCrypto.x509Ed25519FromRaw(serverPublicKeyRaw)
                : serverPublicKeyRaw;
        PublicKey key = KeyFactory.getInstance(ALGORITHM)
                .generatePublic(new X509EncodedKeySpec(serverPublicKeyX509));
        Signature verifier = Signature.getInstance(ALGORITHM);
        verifier.initVerify(key);
        verifier.update(challengeMessage(serverId, nonce, ephemeralPublicKeyRaw));
        return verifier.verify(signature);
    }

    private static void verifyKeyPair(KeyPair pair) throws GeneralSecurityException {
        byte[] probe = "authmod-key-probe".getBytes(StandardCharsets.UTF_8);
        Signature signer = Signature.getInstance(ALGORITHM);
        signer.initSign(pair.getPrivate());
        signer.update(probe);
        byte[] signature = signer.sign();
        Signature verifier = Signature.getInstance(ALGORITHM);
        verifier.initVerify(pair.getPublic());
        verifier.update(probe);
        if (!verifier.verify(signature)) {
            throw new GeneralSecurityException("Server identity public/private keys do not match");
        }
    }

    private static String fingerprint(byte[] rawPublicKey) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(rawPublicKey);
            return HexFormat.of().formatHex(digest);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }

    private static byte[] decodeKey(String value, String label) throws GeneralSecurityException {
        try {
            return Base64.getDecoder().decode(value.trim());
        } catch (IllegalArgumentException standardError) {
            try {
                return Base64.getUrlDecoder().decode(value.trim());
            } catch (IllegalArgumentException urlError) {
                throw new GeneralSecurityException("Invalid " + label + " encoding", urlError);
            }
        }
    }

    private static String optString(JsonObject json, String key) {
        if (json.has(key) && json.get(key).isJsonPrimitive()) {
            return json.get(key).getAsString();
        }
        return null;
    }

    private static void writeSecure(Path path, String content) throws IOException {
        Path parent = path.toAbsolutePath().getParent();
        Set<PosixFilePermission> ownerOnly = EnumSet.of(
                PosixFilePermission.OWNER_READ,
                PosixFilePermission.OWNER_WRITE);
        if (parent != null && supportsPosix(parent)) {
            Files.deleteIfExists(path);
            Files.createFile(path, PosixFilePermissions.asFileAttribute(ownerOnly));
            Files.writeString(path, content, StandardCharsets.UTF_8,
                    StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE);
        } else {
            Files.writeString(path, content, StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE);
        }
    }

    private static boolean supportsPosix(Path path) {
        try {
            return Files.getFileStore(path).supportsFileAttributeView("posix");
        } catch (IOException | UnsupportedOperationException e) {
            return false;
        }
    }

    private static void restrictPermissions(Path path) {
        try {
            if (supportsPosix(path)) {
                Files.setPosixFilePermissions(path, EnumSet.of(
                        PosixFilePermission.OWNER_READ,
                        PosixFilePermission.OWNER_WRITE));
            }
        } catch (IOException | UnsupportedOperationException ignored) {
            // Best effort.
        }
    }
}
