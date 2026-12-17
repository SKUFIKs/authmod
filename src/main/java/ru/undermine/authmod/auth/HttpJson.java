package ru.undermine.authmod.auth;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import javax.annotation.Nullable;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * Small shared JSON-over-HTTP helper. All methods are non-blocking: the request
 * runs on a daemon executor and the caller gets a {@link CompletableFuture}.
 *
 * <p>Bodies are never written to the log because login/registration bodies contain
 * plaintext passwords. Only method, URL, status, duration and request ids are logged.
 */
public final class HttpJson {
    private static final ExecutorService EXECUTOR = Executors.newFixedThreadPool(2, running -> {
        Thread thread = new Thread(running, "AuthMod-Http");
        thread.setDaemon(true);
        return thread;
    });

    private static volatile HttpClient httpClient;

    private HttpJson() {
    }

    public record Response(int status, String body, long durationMillis, String retryAfter) {
        public Response(int status, String body) {
            this(status, body, 0L, "");
        }

        public boolean ok() {
            return status >= 200 && status < 300;
        }
    }

    public static CompletableFuture<Response> postAsync(String url, @Nullable String bearerToken, @Nullable String jsonBody, int timeoutSeconds) {
        return postAsync(url, bearerToken, jsonBody, timeoutSeconds, null);
    }

    public static CompletableFuture<Response> getAsync(String url, @Nullable String bearerToken, int timeoutSeconds) {
        HttpRequest request;
        try {
            URI uri = URI.create(url);
            if (!isAllowedTransport(uri)) {
                throw new IllegalArgumentException("API endpoint must use HTTPS (plain HTTP is allowed only for loopback)");
            }
            HttpRequest.Builder builder = HttpRequest.newBuilder(uri)
                    .timeout(Duration.ofSeconds(Math.max(1, timeoutSeconds)))
                    .header("Accept", "application/json")
                    .GET();
            if (bearerToken != null) {
                builder.header("Authorization", "Bearer " + bearerToken);
            }
            request = builder.build();
        } catch (RuntimeException e) {
            AuthLog.LOGGER.warn("[auth] Invalid HTTP request: url={}, error={}", url, e.toString());
            return CompletableFuture.completedFuture(new Response(0, e.getMessage() == null ? "bad request" : e.getMessage()));
        }

        AuthLog.LOGGER.debug("[auth] HTTP GET {} (bearer={}, timeout={}s)",
                url, bearerToken != null, Math.max(1, timeoutSeconds));
        return CompletableFuture.supplyAsync(() -> send(request), EXECUTOR);
    }

    public static CompletableFuture<Response> postAsync(String url, @Nullable String bearerToken, @Nullable String jsonBody,
                                                        int timeoutSeconds, @Nullable String internalToken) {
        HttpRequest request;
        try {
            request = buildRequest(url, bearerToken, jsonBody, timeoutSeconds, internalToken);
        } catch (RuntimeException e) {
            AuthLog.LOGGER.warn("[auth] Invalid HTTP request: url={}, error={}", url, e.toString());
            return CompletableFuture.completedFuture(new Response(0, e.getMessage() == null ? "bad request" : e.getMessage()));
        }

        AuthLog.LOGGER.debug("[auth] HTTP POST {} (bearer={}, internalToken={}, bodyBytes={}, timeout={}s)",
                url,
                bearerToken != null,
                internalToken != null,
                jsonBody == null ? 0 : jsonBody.length(),
                Math.max(1, timeoutSeconds));

        return CompletableFuture.supplyAsync(() -> send(request), EXECUTOR);
    }

    private static HttpRequest buildRequest(String url, @Nullable String bearerToken, @Nullable String jsonBody,
                                            int timeoutSeconds, @Nullable String internalToken) {
        URI uri = URI.create(url);
        if (!isAllowedTransport(uri)) {
            throw new IllegalArgumentException("API endpoint must use HTTPS (plain HTTP is allowed only for loopback)");
        }
        HttpRequest.Builder builder = HttpRequest.newBuilder(uri)
                .timeout(Duration.ofSeconds(Math.max(1, timeoutSeconds)))
                .header("Accept", "application/json");
        if (bearerToken != null) {
            builder.header("Authorization", "Bearer " + bearerToken);
        }
        if (internalToken != null) {
            builder.header("X-Internal-Token", internalToken);
        }
        if (jsonBody == null) {
            builder.POST(HttpRequest.BodyPublishers.noBody());
        } else {
            builder.header("Content-Type", "application/json; charset=utf-8");
            builder.POST(HttpRequest.BodyPublishers.ofString(jsonBody, StandardCharsets.UTF_8));
        }
        return builder.build();
    }

    static boolean isAllowedTransport(URI uri) {
        if (uri.getRawUserInfo() != null || uri.getHost() == null) {
            return false;
        }
        String scheme = uri.getScheme();
        if (scheme == null) {
            return false;
        }
        if ("https".equalsIgnoreCase(scheme)) {
            return true;
        }
        if (!"http".equalsIgnoreCase(scheme)) {
            return false;
        }
        String host = uri.getHost();
        String normalized = host.startsWith("[") && host.endsWith("]")
                ? host.substring(1, host.length() - 1)
                : host;
        return "localhost".equalsIgnoreCase(normalized)
                || "127.0.0.1".equals(normalized)
                || "::1".equals(normalized);
    }

    private static Response send(HttpRequest request) {
        long start = System.nanoTime();
        try {
            HttpResponse<String> response = client()
                    .send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            long durationMs = (System.nanoTime() - start) / 1_000_000L;
            String retryAfter = response.headers().firstValue("Retry-After").orElse("");
            AuthLog.LOGGER.debug("[auth] HTTP {} {} -> {} in {} ms (retryAfter={})",
                    request.method(), request.uri(), response.statusCode(), durationMs, retryAfter);
            return new Response(response.statusCode(), response.body(), durationMs, retryAfter);
        } catch (IOException e) {
            long durationMs = (System.nanoTime() - start) / 1_000_000L;
            AuthLog.LOGGER.debug("[auth] HTTP {} {} failed after {} ms: {}",
                    request.method(), request.uri(), durationMs, e.toString());
            return new Response(0, e.getClass().getSimpleName() + ": " + e.getMessage(), durationMs, "");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new Response(0, "interrupted", (System.nanoTime() - start) / 1_000_000L, "");
        }
    }

    private static HttpClient client() {
        HttpClient client = httpClient;
        if (client == null) {
            synchronized (HttpJson.class) {
                if (httpClient == null) {
                    httpClient = HttpClient.newBuilder()
                            .connectTimeout(Duration.ofSeconds(10))
                            // Never resend credentials bodies or custom secret headers to a redirect target.
                            .followRedirects(HttpClient.Redirect.NEVER)
                            .build();
                }
                client = httpClient;
            }
        }
        return client;
    }

    /**
     * @return parsed object or {@code null} when the body is not a JSON object
     */
    @Nullable
    public static JsonObject parseObject(@Nullable String body) {
        if (body == null || body.isBlank()) {
            return null;
        }
        try {
            return JsonParser.parseString(body).getAsJsonObject();
        } catch (RuntimeException e) {
            return null;
        }
    }
}
