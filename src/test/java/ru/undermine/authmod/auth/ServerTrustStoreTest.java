package ru.undermine.authmod.auth;

import java.security.SecureRandom;
import java.util.List;

import org.junit.jupiter.api.Test;

import ru.undermine.authmod.net.AuthCrypto;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ServerTrustStoreTest {
    @Test
    void verifiesChallengeWithRegisteredRawKey() throws Exception {
        ServerIdentity identity = ServerIdentity.generate("1");
        byte[] nonce = new byte[32];
        byte[] ephemeral = new byte[32];
        SecureRandom random = new SecureRandom();
        random.nextBytes(nonce);
        random.nextBytes(ephemeral);
        byte[] signature = identity.signChallenge(nonce, ephemeral);
        ServerTrustStore.TrustedKey key = ServerTrustStore.parseKey(
                identity.publicKeyBase64Url(), identity.fingerprint());
        assertNotNull(key);
        assertTrue(ServerTrustStore.verifyChallenge(
                "1", identity.publicKeyEncoded(), nonce, ephemeral, signature, List.of(key)));
        assertFalse(ServerTrustStore.verifyChallenge(
                "2", identity.publicKeyEncoded(), nonce, ephemeral, signature, List.of(key)));
    }

    @Test
    void rejectsFingerprintMismatchAndAcceptsHexKey() {
        byte[] raw = new byte[32];
        raw[0] = 1;
        String base64 = AuthCrypto.base64Url(raw);
        String fingerprint = ServerTrustStore.fingerprint(raw);
        String hex = java.util.HexFormat.of().formatHex(raw);

        assertNotNull(ServerTrustStore.parseKey(base64, fingerprint));
        assertNotNull(ServerTrustStore.parseKey(hex, fingerprint));
        assertTrue(ServerTrustStore.parseKey(base64, "0".repeat(64)) == null);
    }
}
