package ru.undermine.authmod.auth;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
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
}
