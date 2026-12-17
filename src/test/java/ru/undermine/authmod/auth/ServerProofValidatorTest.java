package ru.undermine.authmod.auth;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ServerProofValidatorTest {
    @Test
    void parsesValidProofResponse() {
        ServerProofValidator.Result result = ServerProofValidator.parse(200, """
                {
                  "valid": true,
                  "message": "Server proof is valid.",
                  "userId": 42,
                  "username": "Steve",
                  "role": "user",
                  "serverId": "1",
                  "nonce": "nonce-1",
                  "jti": "jti-1",
                  "tokenVersion": 0,
                  "issuedAt": 1797429900,
                  "expiresAt": 1797429960,
                  "consumedAt": 1797429902
                }
                """, null);

        assertEquals(ServerProofValidator.Outcome.VALID, result.outcome());
        assertTrue(result.valid());
        assertEquals("Steve", result.login());
        assertEquals("42", result.userId());
        assertEquals("user", result.role());
        assertEquals("nonce-1", result.nonce());
        assertEquals("jti-1", result.jti());
    }

    @Test
    void rejectsProofOnNon2xxEvenWithValidTrue() {
        ServerProofValidator.Result result = ServerProofValidator.parse(500, """
                {"valid":true,"message":"proxy error"}
                """, null);

        assertEquals(ServerProofValidator.Outcome.ERROR, result.outcome());
        assertNull(result.login());
    }

    @Test
    void treats401AsInvalid() {
        ServerProofValidator.Result result = ServerProofValidator.parse(401, """
                {"valid":false,"error":"PROOF_REVOKED","message":"revoked"}
                """, null);

        assertEquals(ServerProofValidator.Outcome.INVALID, result.outcome());
        assertEquals("PROOF_REVOKED", result.errorCode());
    }

    @Test
    void treatsReplayConflictAsInvalid() {
        ServerProofValidator.Result result = ServerProofValidator.parse(409, """
                {"valid":false,"error":"PROOF_ALREADY_USED","message":"already used"}
                """, null);

        assertEquals(ServerProofValidator.Outcome.INVALID, result.outcome());
        assertEquals("PROOF_ALREADY_USED", result.errorCode());
    }
}
