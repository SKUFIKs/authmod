package ru.undermine.authmod.auth;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ServerIdentityTest {
    @Test
    void signsAndVerifiesServerChallenge() throws Exception {
        ServerIdentity identity = ServerIdentity.generate("1");
        byte[] nonce = new byte[32];
        new SecureRandom().nextBytes(nonce);
        byte[] ephemeral = new byte[32];
        new SecureRandom().nextBytes(ephemeral);

        byte[] signature = identity.signChallenge(nonce, ephemeral);

        assertEquals(32, identity.publicKeyEncoded().length);
        assertTrue(identity.fingerprint().matches("[0-9a-f]{64}"));
        assertTrue(ServerIdentity.verifyChallenge(
                identity.publicKeyEncoded(), "1", nonce, ephemeral, signature));
        assertFalse(ServerIdentity.verifyChallenge(
                identity.publicKeyEncoded(), "2", nonce, ephemeral, signature));
        byte[] otherEphemeral = ephemeral.clone();
        otherEphemeral[0] ^= 1;
        assertFalse(ServerIdentity.verifyChallenge(
                identity.publicKeyEncoded(), "1", nonce, otherEphemeral, signature));
    }

    @Test
    void persistsAndReloadsTheSameKey(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("server-key.json");

        ServerIdentity first = ServerIdentity.loadOrCreate(file, "1");
        ServerIdentity second = ServerIdentity.loadOrCreate(file, "1");

        assertTrue(Files.isRegularFile(file));
        assertEquals(first.publicKeyBase64Url(), second.publicKeyBase64Url());
        assertEquals(first.fingerprint(), second.fingerprint());
        assertEquals("1", second.serverId());
    }
}
