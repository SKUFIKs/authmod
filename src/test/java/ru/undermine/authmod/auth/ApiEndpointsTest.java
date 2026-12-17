package ru.undermine.authmod.auth;

import java.net.URI;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ApiEndpointsTest {
    @Test
    void joinsBaseUrlAndPath() {
        assertEquals("https://api.example.com/api/v1.0/login",
                ApiEndpoints.join("https://api.example.com/", "/api/v1.0/login"));
        assertEquals("https://api.example.com/api/v1.0/login",
                ApiEndpoints.join("https://api.example.com", "api/v1.0/login"));
    }

    @Test
    void defaultApiUrlUsesHttps() {
        assertTrue(ApiEndpoints.DEFAULT_BASE_URL.startsWith("https://"),
                "The default API URL must use HTTPS");
    }

    @Test
    void buildsServerKeyRegistrationUrlFromTemplate() {
        assertEquals("https://api.example.com/api/v1.0/servers/42/auth-keys",
                ApiEndpoints.serverKeyRegistrationUrl(
                        "https://api.example.com/",
                        "/api/v1.0/servers/{serverId}/auth-keys",
                        "42"));
        assertEquals("https://api.example.com/api/v1.0/servers/7/auth-keys",
                ApiEndpoints.serverKeyRegistrationUrl(
                        "https://api.example.com", " ", "7"));
    }

    @Test
    void rejectsPlainHttpExceptLoopback() {
        assertTrue(HttpJson.isAllowedTransport(URI.create("https://api.example.com/api")));
        assertFalse(HttpJson.isAllowedTransport(URI.create("http://api.example.com/api")));
        assertFalse(HttpJson.isAllowedTransport(URI.create("file:///tmp/api")));
        assertFalse(HttpJson.isAllowedTransport(URI.create("https://user:pass@api.example.com/api")));
        assertTrue(HttpJson.isAllowedTransport(URI.create("http://127.0.0.1:8080/api")));
        assertTrue(HttpJson.isAllowedTransport(URI.create("http://localhost:8080/api")));
        assertTrue(HttpJson.isAllowedTransport(URI.create("http://[::1]:8080/api")));
    }

    @Test
    void postAsyncRejectsInsecureUrlWithoutNetworkCall() {
        HttpJson.Response response = HttpJson.postAsync("http://example.com/api", null, "{}", 1).join();

        assertEquals(0, response.status());
        assertTrue(response.body().contains("HTTPS"));
    }
}
