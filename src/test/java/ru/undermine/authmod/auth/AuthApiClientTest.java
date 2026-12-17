package ru.undermine.authmod.auth;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuthApiClientTest {
    @Test
    void parsesSuccessfulLogin() {
        AuthApiClient.AuthResponse response = AuthApiClient.parseLoginResponse(200, """
                {"token":"a.b.c","expiresIn":2592000,"success":true,"message":"","userId":3,"login":"authtest"}
                """);

        assertTrue(response.success());
        assertEquals("a.b.c", response.token());
        assertEquals(3L, response.userId());
        assertEquals("authtest", response.login());
    }

    @Test
    void parses401Failure() {
        AuthApiClient.AuthResponse response = AuthApiClient.parseLoginResponse(401, """
                {"status":401,"message":"Invalid username or password!"}
                """);

        assertFalse(response.success());
        assertEquals("Invalid username or password!", response.message());
    }

    @Test
    void parsesRegistrationErrors() {
        AuthApiClient.AuthResponse taken = AuthApiClient.parseLoginResponse(409, """
                {"status":409,"error":"USERNAME_TAKEN","message":"User with this username already exists!","request_id":"req-1"}
                """);

        assertFalse(taken.success());
        assertEquals("USERNAME_TAKEN", taken.errorCode());
        assertEquals("User with this username already exists!", taken.message());
        assertEquals("req-1", taken.requestId());

        AuthApiClient.AuthResponse limited = AuthApiClient.parseLoginResponse(429, """
                {"status":429,"error":"DEVICE_LIMIT","message":"Account limit exceeded for this device (2)."}
                """);

        assertFalse(limited.success());
        assertEquals("DEVICE_LIMIT", limited.errorCode());
    }

    @Test
    void parsesTelegramVerificationChallengeOnLogin() {
        AuthApiClient.AuthResponse response = AuthApiClient.parseLoginResponse(403, """
                {"status":403,"error":"TELEGRAM_NOT_VERIFIED","message":"Account requires Telegram verification.","challengeId":"11111111-1111-1111-1111-111111111111","botLink":"https://t.me/staging_undermine_bot?start=link_abc","expiresAt":"2026-12-05T12:00:00Z"}
                """);

        assertFalse(response.success());
        assertTrue(response.requiresVerification());
        assertEquals("TELEGRAM_NOT_VERIFIED", response.errorCode());
        assertEquals("11111111-1111-1111-1111-111111111111", response.challengeId());
        assertEquals("https://t.me/staging_undermine_bot?start=link_abc", response.botLink());
    }

    @Test
    void parsesRegistrationChallenge() {
        AuthApiClient.AuthResponse response = AuthApiClient.parseRegistrationResponse(200, """
                {"success":true,"message":"Registration created. Confirm your account via Telegram.","userId":3,"login":"authtest","requiresVerification":true,"challengeId":"11111111-1111-1111-1111-111111111111","botLink":"https://t.me/staging_undermine_bot?start=link_abc","expiresAt":"2026-12-05T12:00:00Z"}
                """);

        assertTrue(response.success());
        assertTrue(response.requiresVerification());
        assertTrue(response.hasChallenge());
        assertEquals(3L, response.userId());
        assertEquals("authtest", response.login());
        assertEquals("https://t.me/staging_undermine_bot?start=link_abc", response.botLink());
    }

    @Test
    void parsesResendChallenge() {
        AuthApiClient.AuthResponse response = AuthApiClient.parseChallengeResponse(200, """
                {"challengeId":"22222222-2222-2222-2222-222222222222","botLink":"https://t.me/staging_undermine_bot?start=link_new","expiresAt":"2026-12-05T12:10:00Z"}
                """);

        assertTrue(response.success());
        assertTrue(response.requiresVerification());
        assertEquals("22222222-2222-2222-2222-222222222222", response.challengeId());
        assertEquals("https://t.me/staging_undermine_bot?start=link_new", response.botLink());
    }

    @Test
    void parsesInvalidCodeAttempts() {
        AuthApiClient.AuthResponse response = AuthApiClient.parseLoginResponse(400, """
                {"status":400,"error":"INVALID_CODE","message":"Invalid verification code.","remainingAttempts":4}
                """);

        assertFalse(response.success());
        assertEquals("INVALID_CODE", response.errorCode());
        assertEquals(4, response.remainingAttempts());
    }

    @Test
    void rejectsLoginWithoutToken() {
        AuthApiClient.AuthResponse response = AuthApiClient.parseLoginResponse(200, """
                {"success":true,"message":"Registration successful!","userId":3,"login":"authtest"}
                """);

        assertFalse(response.success());
    }

    @Test
    void handlesNetworkFailure() {
        AuthApiClient.AuthResponse response = AuthApiClient.parseLoginResponse(0, "ConnectException: timeout");

        assertFalse(response.success());
        assertEquals("ConnectException: timeout", response.message());
    }

    @Test
    void parsesServerAssertionResponse() {
        AuthApiClient.ServerAssertionResponse response = AuthApiClient.parseServerAssertionResponse(200, """
                {"proof":"signed.server.proof","request_id":"req-9"}
                """);

        assertTrue(response.success());
        assertEquals("signed.server.proof", response.proof());
        assertEquals("req-9", response.requestId());
    }

    @Test
    void parsesServerAssertionFailure() {
        AuthApiClient.ServerAssertionResponse response = AuthApiClient.parseServerAssertionResponse(403, """
                {"error":"SERVER_NOT_REGISTERED","message":"Unknown server key","request_id":"req-10"}
                """);

        assertFalse(response.success());
        assertEquals("SERVER_NOT_REGISTERED", response.errorCode());
        assertEquals("Unknown server key", response.message());
        assertEquals("req-10", response.requestId());
    }

    @Test
    void parsesServerAuthKeysResponse() {
        AuthApiClient.ServerAuthKeysResponse response = AuthApiClient.parseServerAuthKeysResponse(200, """
                {"serverId":1,"keys":[{"fingerprint":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","publicKey":"base64url-key","algorithm":"Ed25519"}]}
                """);

        assertTrue(response.success());
        assertEquals(1, response.keys().size());
        assertEquals("base64url-key", response.keys().get(0).publicKey());
        assertEquals("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                response.keys().get(0).fingerprint());
    }

    @Test
    void parsesServerKeyRegistrationResponse() {
        AuthApiClient.ServerKeyRegistrationResponse response =
                AuthApiClient.parseServerKeyRegistrationResponse(200, """
                        {
                          "serverId": 1,
                          "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                          "publicKey": "base64url-key",
                          "algorithm": "Ed25519",
                          "isActive": true
                        }
                        """);

        assertTrue(response.success());
        assertEquals("base64url-key", response.publicKey());
        assertEquals("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                response.fingerprint());
        assertEquals("Ed25519", response.algorithm());
        assertTrue(response.active());
    }

    @Test
    void parsesServerKeyRegistrationFailure() {
        AuthApiClient.ServerKeyRegistrationResponse response =
                AuthApiClient.parseServerKeyRegistrationResponse(401, """
                        {"error":"UNAUTHORIZED","message":"A valid X-Internal-Token header is required.","request_id":"req-11"}
                        """);

        assertFalse(response.success());
        assertEquals("UNAUTHORIZED", response.errorCode());
        assertEquals("req-11", response.requestId());
    }
}
