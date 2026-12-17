package ru.undermine.authmod.auth;

import net.neoforged.neoforge.common.ModConfigSpec;

/**
 * Server config ({@code config/authmod-server.toml}) — used on dedicated servers
 * (and the integrated server in singleplayer).
 */
public final class AuthServerConfig {
    private static final ModConfigSpec.Builder BUILDER = new ModConfigSpec.Builder();

    public static final ModConfigSpec.BooleanValue ENABLED = BUILDER
            .comment("Enable the auth handshake and the /log, /reg limbo mode")
            .define("enabled", true);

    public static final ModConfigSpec.BooleanValue ALLOW_UNAUTHENTICATED_JOIN = BUILDER
            .comment("Let players without a valid token join in the restricted limbo mode instead of disconnecting")
            .define("allowUnauthenticatedJoin", true);

    public static final ModConfigSpec.BooleanValue ENFORCE_ON_INTEGRATED_SERVER = BUILDER
            .comment("Also restrict the local singleplayer/LAN host (remote LAN players are always restricted)")
            .define("enforceOnIntegratedServer", false);

    public static final ModConfigSpec.BooleanValue ALLOW_CLIENTS_WITHOUT_MOD = BUILDER
            .comment("Allow clients without the authmod installed (they cannot authenticate, so they stay in limbo)")
            .define("allowClientsWithoutMod", false);

    public static final ModConfigSpec.BooleanValue VALIDATE_WITH_API = BUILDER
            .comment("Check tokens against the authentication API (signature, expiry, ban, role, token version)")
            .define("validateWithApi", true);

    public static final ModConfigSpec.BooleanValue BIND_TOKEN_TO_PLAYER = BUILDER
            .comment("Reject a token whose account name does not match the joining player's name")
            .define("bindTokenToPlayer", true);

    public static final ModConfigSpec.ConfigValue<String> API_BASE_URL = BUILDER
            .comment("Base URL of the authentication API used to validate tokens")
            .define("apiBaseUrl", "https://api.example.com");

    public static final ModConfigSpec.ConfigValue<String> VALIDATE_ENDPOINT = BUILDER
            .comment("Path of the validate-token endpoint, appended to the API base URL")
            .define("validateEndpoint", "/api/v1.0/validate-token");

    public static final ModConfigSpec.ConfigValue<String> SERVER_ID = BUILDER
            .comment("Registered numeric UnderMine server_manifests.id for proof-based auth (empty = legacy; env UNDERMINE_AUTH_SERVER_ID overrides)")
            .define("serverId", "");

    public static final ModConfigSpec.ConfigValue<String> SERVER_KEY_FILE = BUILDER
            .comment("Ed25519 server identity key file, relative to the config directory")
            .define("serverKeyFile", "authmod-server-key.json");

    public static final ModConfigSpec.BooleanValue AUTO_REGISTER_SERVER_KEY = BUILDER
            .comment("Automatically upload the generated Ed25519 public key to the UnderMine API at server startup")
            .define("autoRegisterServerKey", true);

    public static final ModConfigSpec.ConfigValue<String> SERVER_KEY_REGISTRATION_TOKEN = BUILDER
            .comment("Shared X-Internal-Token for automatic public-key registration; env UNDERMINE_SERVER_AUTH_TOKEN overrides; falls back to chatReportToken / UNDERMINE_CHAT_TOKEN")
            .define("serverKeyRegistrationToken", "");

    public static final ModConfigSpec.ConfigValue<String> REGISTER_SERVER_KEY_ENDPOINT = BUILDER
            .comment("Endpoint template for automatic public-key registration; {serverId} is replaced with the configured serverId")
            .define("registerServerKeyEndpoint", ApiEndpoints.DEFAULT_SERVER_KEY_REGISTRATION_ENDPOINT);

    public static final ModConfigSpec.ConfigValue<String> VALIDATE_SERVER_PROOF_ENDPOINT = BUILDER
            .comment("Endpoint that validates a server-scoped proof; appended to the API base URL")
            .define("validateServerProofEndpoint", "/api/v1.0/auth/server-assertion/validate");

    public static final ModConfigSpec.IntValue HTTP_TIMEOUT_SECONDS = BUILDER
            .comment("Timeout for the token validation HTTP request")
            .defineInRange("httpTimeoutSeconds", 10, 1, 120);

    public static final ModConfigSpec.IntValue VALIDATION_CACHE_SECONDS = BUILDER
            .comment("How long an accepted credential is trusted before asking the API again (0 disables cache/rechecks; session/proof expiry is still enforced)")
            .defineInRange("validationCacheSeconds", 300, 0, 86400);

    public static final ModConfigSpec.BooleanValue DISCONNECT_ON_VALIDATION_ERROR = BUILDER
            .comment("Disconnect when the token could not be validated during login (network error, non-200 response)")
            .define("disconnectOnValidationError", false);

    public static final ModConfigSpec.IntValue REMINDER_SECONDS = BUILDER
            .comment("How often unauthenticated players are reminded to use /log or /reg")
            .defineInRange("reminderSeconds", 8, 1, 300);

    public static final ModConfigSpec.IntValue AUTH_TIMEOUT_SECONDS = BUILDER
            .comment("How long an unauthenticated player may stay in limbo before being disconnected (0 disables the timer)")
            .defineInRange("authTimeoutSeconds", 120, 0, 3600);

    public static final ModConfigSpec.IntValue AUTH_ATTEMPT_COOLDOWN_SECONDS = BUILDER
            .comment("Minimum delay between authentication attempts from one player")
            .defineInRange("authAttemptCooldownSeconds", 3, 0, 60);

    public static final ModConfigSpec.BooleanValue CHAT_REPORT_ENABLED = BUILDER
            .comment("Send in-game chat messages to the UnderMine API")
            .define("chatReportEnabled", false);

    public static final ModConfigSpec.ConfigValue<String> CHAT_REPORT_ENDPOINT = BUILDER
            .comment("Chat ingest endpoint, appended to apiBaseUrl")
            .define("chatReportEndpoint", "/api/v1.0/server-chat");

    public static final ModConfigSpec.LongValue CHAT_REPORT_SERVER_ID = BUILDER
            .comment("server_manifests.id in the UnderMine API")
            .defineInRange("chatReportServerId", 0L, 0L, Long.MAX_VALUE);

    public static final ModConfigSpec.ConfigValue<String> CHAT_REPORT_TOKEN = BUILDER
            .comment("Shared X-Internal-Token for chat ingest; can also be set via UNDERMINE_CHAT_TOKEN")
            .define("chatReportToken", "");

    public static final ModConfigSpec.IntValue CHAT_REPORT_TIMEOUT_SECONDS = BUILDER
            .comment("Timeout for the chat ingest HTTP request")
            .defineInRange("chatReportTimeoutSeconds", 5, 1, 30);

    public static final ModConfigSpec.IntValue CHAT_LOCAL_RADIUS = BUILDER
            .comment("Maximum distance in blocks for messages in the local chat channel")
            .defineInRange("chatLocalRadius", 100, 1, 10000);

    public static final ModConfigSpec SPEC = BUILDER.build();

    private AuthServerConfig() {
    }
}
