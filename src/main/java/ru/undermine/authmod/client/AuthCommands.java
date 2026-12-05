package ru.undermine.authmod.client;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import com.mojang.brigadier.CommandDispatcher;
import com.mojang.brigadier.arguments.StringArgumentType;

import net.minecraft.client.Minecraft;
import net.minecraft.commands.CommandSourceStack;
import net.minecraft.commands.Commands;
import net.minecraft.network.chat.Component;

import ru.undermine.authmod.auth.AuthApiClient;
import ru.undermine.authmod.auth.AuthLog;
import ru.undermine.authmod.auth.DeviceIdProvider;
import ru.undermine.authmod.auth.MessageConfig;
import ru.undermine.authmod.auth.SessionStore;
import ru.undermine.authmod.net.ClientAuth;
/**
 * Client-side /log and /reg commands.
 *
 * <p>They are handled locally by the client, so the password goes only to the UnderMine
 * API over HTTPS and never to the game server or its logs. On success the token is stored
 * for future sessions and, when the server supports authmod, sent over the encrypted
 * session channel.
 */
public final class AuthCommands {
    private static final long COOLDOWN_MILLIS = 1500L;
    private static long lastAttempt;

    private static String pendingChallengeId = "";
    private static String pendingBotLink = "";
    private static String pendingLogin = "";
    private static boolean pendingRegistration;

    private AuthCommands() {
    }

    public static void register(CommandDispatcher<CommandSourceStack> dispatcher) {
        for (String name : new String[] {"log", "login"}) {
            dispatcher.register(Commands.literal(name)
                    .then(Commands.argument("password", StringArgumentType.greedyString())
                            .executes(context -> {
                                login(StringArgumentType.getString(context, "password"));
                                return 1;
                            })));
        }

        for (String name : new String[] {"reg", "register"}) {
            dispatcher.register(Commands.literal(name)
                    .then(Commands.argument("password", PasswordArgument.password())
                            .then(Commands.argument("confirmation", PasswordArgument.password())
                                    .executes(context -> {
                                        register(
                                                PasswordArgument.getPassword(context, "password"),
                                                PasswordArgument.getPassword(context, "confirmation"));
                                        return 1;
                                    }))));
        }

        dispatcher.register(Commands.literal("verify")
                .then(Commands.argument("code", StringArgumentType.word())
                        .executes(context -> {
                            verify(StringArgumentType.getString(context, "code"));
                            return 1;
                        })));

        dispatcher.register(Commands.literal("resend")
                .executes(context -> {
                    resend();
                    return 1;
                }));
    }

    private static void login(String password) {
        Minecraft minecraft = Minecraft.getInstance();
        if (minecraft.player == null || minecraft.getConnection() == null) {
            message(MessageConfig.client("noServer", "authmod.auth.command.no_server", MessageConfig.Kind.WARNING));
            return;
        }
        if (password == null || password.isBlank()) {
            message(MessageConfig.client("usageLog", "authmod.auth.command.usage_log", MessageConfig.Kind.WARNING));
            return;
        }
        if (!cooldown()) {
            return;
        }

        String login = minecraft.player.getGameProfile().getName();
        AuthLog.LOGGER.info("[auth] /log command: player={}", login);
        message(MessageConfig.client("working", "authmod.auth.command.working", MessageConfig.Kind.INFO));
        AuthApiClient.loginAsync(login, password).whenComplete((response, error) ->
                minecraft.execute(() -> {
                    if (response != null && response.requiresVerification()) {
                        beginVerification(login, response, false);
                    } else {
                        onResult(login, response, error, false);
                    }
                }));
    }

    private static void register(String password, String confirmation) {
        Minecraft minecraft = Minecraft.getInstance();
        if (minecraft.player == null || minecraft.getConnection() == null) {
            message(MessageConfig.client("noServer", "authmod.auth.command.no_server", MessageConfig.Kind.WARNING));
            return;
        }
        if (password == null || password.isBlank() || confirmation == null || confirmation.isBlank()) {
            message(MessageConfig.client("usageReg", "authmod.auth.command.usage_reg", MessageConfig.Kind.WARNING));
            return;
        }
        if (!password.equals(confirmation)) {
            message(MessageConfig.client("passwordMismatch", "authmod.auth.command.password_mismatch", MessageConfig.Kind.ERROR));
            return;
        }

        int passwordBytes = password.getBytes(StandardCharsets.UTF_8).length;
        if (password.length() < 8 || passwordBytes > 72) {
            message(MessageConfig.client("passwordPolicy", "authmod.auth.command.password_policy", MessageConfig.Kind.ERROR));
            return;
        }
        if (!cooldown()) {
            return;
        }

        String login = minecraft.player.getGameProfile().getName();
        DeviceIdProvider.Info device = DeviceIdProvider.info();
        AuthLog.LOGGER.info("[auth] /reg command: player={}, device={} ({})",
                login, AuthLog.mask(device.id()), device.source());
        message(MessageConfig.client("working", "authmod.auth.command.working", MessageConfig.Kind.INFO));
        AuthApiClient.registerAsync(login, password, device.id()).whenComplete((response, error) ->
                minecraft.execute(() -> {
                    if (response != null && response.requiresVerification()) {
                        beginVerification(login, response, true);
                    } else {
                        onResult(login, response, error, true);
                    }
                }));
    }

    private static void beginVerification(String login, AuthApiClient.AuthResponse response, boolean registration) {
        if (!response.hasChallenge()) {
            message(MessageConfig.client("verifyNoLink", "authmod.auth.command.verify_no_link",
                    MessageConfig.Kind.ERROR));
            return;
        }

        pendingChallengeId = response.challengeId();
        pendingBotLink = response.botLink();
        pendingLogin = login;
        pendingRegistration = registration;

        message(MessageConfig.client("verifyRequired", "authmod.auth.command.verify_required",
                MessageConfig.Kind.INFO, login));
        message(MessageConfig.literal(pendingBotLink, MessageConfig.Kind.INFO));
        message(MessageConfig.client("verifyUsage", "authmod.auth.command.verify_usage",
                MessageConfig.Kind.INFO));
    }

    private static void verify(String code) {
        if (pendingChallengeId == null || pendingChallengeId.isBlank()) {
            message(MessageConfig.client("verifyNoPending", "authmod.auth.command.verify_no_pending",
                    MessageConfig.Kind.WARNING));
            return;
        }
        if (code == null || !code.matches("\\d{6}")) {
            message(MessageConfig.client("verifyUsage", "authmod.auth.command.verify_usage",
                    MessageConfig.Kind.WARNING));
            return;
        }
        if (!cooldown()) {
            return;
        }

        String login = pendingLogin;
        boolean registration = pendingRegistration;
        message(MessageConfig.client("working", "authmod.auth.command.working", MessageConfig.Kind.INFO));
        AuthApiClient.confirmTelegramAsync(pendingChallengeId, code).whenComplete((response, error) ->
                Minecraft.getInstance().execute(() -> {
                    if (error != null || response == null || !response.success()) {
                        message(AuthMessages.error(response));
                        return;
                    }

                    clearPendingVerification();
                    onResult(login, response, error, registration);
                }));
    }

    private static void resend() {
        if (pendingChallengeId == null || pendingChallengeId.isBlank()) {
            message(MessageConfig.client("verifyNoPending", "authmod.auth.command.verify_no_pending",
                    MessageConfig.Kind.WARNING));
            return;
        }
        if (!cooldown()) {
            return;
        }

        message(MessageConfig.client("working", "authmod.auth.command.working", MessageConfig.Kind.INFO));
        AuthApiClient.resendTelegramAsync(pendingChallengeId).whenComplete((response, error) ->
                Minecraft.getInstance().execute(() -> {
                    if (error != null || response == null || !response.success()) {
                        message(AuthMessages.error(response));
                        return;
                    }

                    if (response.challengeId() != null && !response.challengeId().isBlank()) {
                        pendingChallengeId = response.challengeId();
                    }
                    if (response.botLink() != null && !response.botLink().isBlank()) {
                        pendingBotLink = response.botLink();
                    }

                    message(MessageConfig.client("verifyResent", "authmod.auth.command.verify_resent",
                            MessageConfig.Kind.SUCCESS));
                    message(MessageConfig.literal(pendingBotLink, MessageConfig.Kind.INFO));
                }));
    }

    private static void clearPendingVerification() {
        pendingChallengeId = "";
        pendingBotLink = "";
        pendingLogin = "";
        pendingRegistration = false;
    }

    private static boolean cooldown() {
        long now = System.currentTimeMillis();
        if (now - lastAttempt < COOLDOWN_MILLIS) {
            message(MessageConfig.client("tooFast", "authmod.auth.command.too_fast", MessageConfig.Kind.WARNING));
            return false;
        }
        lastAttempt = now;
        return true;
    }

    private static void onResult(String attemptedLogin, AuthApiClient.AuthResponse response, Throwable error, boolean registration) {
        if (error != null) {
            AuthLog.LOGGER.error("[auth] In-game auth request failed: player=" + attemptedLogin
                    + ", operation=" + (registration ? "register" : "login"), error);
            message(MessageConfig.client("failed", "authmod.auth.command.failed", MessageConfig.Kind.ERROR,
                    error.getMessage() == null ? error.toString() : error.getMessage()));
            return;
        }

        if (response == null || !response.success()) {
            if (registration && response != null
                    && (response.status() == 409 || "USERNAME_TAKEN".equalsIgnoreCase(response.errorCode()))) {
                // The API only reveals this through a registration conflict; remember it so
                // the limbo reminder switches from /reg to /log.
                AccountHints.remember(attemptedLogin);
                ClientAuth.sendAccountHint(true);
            }
            message(AuthMessages.error(response));
            return;
        }

        try {
            SessionStore.save(response.token(), response.login(), response.userId());
        } catch (IOException e) {
            AuthLog.LOGGER.error("[auth] Could not save the session: player=" + attemptedLogin, e);
            message(MessageConfig.client("saveFailed", "authmod.auth.command.save_failed", MessageConfig.Kind.ERROR));
            return;
        }

        String name = response.login() == null || response.login().isBlank()
                ? attemptedLogin
                : response.login();
        AccountHints.remember(name);

        boolean sent = ClientAuth.sendSessionToken(response.token());
        AuthLog.LOGGER.info("[auth] Auth completed: player={}, account={}, userId={}, sentToServer={}",
                attemptedLogin, name, response.userId(), sent);

        if (sent) {
            message(MessageConfig.client(
                    registration ? "registered" : "waiting",
                    registration ? "authmod.auth.command.registered" : "authmod.auth.command.waiting",
                    MessageConfig.Kind.SUCCESS, name));
        } else {
            message(MessageConfig.client("savedReconnect", "authmod.auth.command.saved_reconnect", MessageConfig.Kind.SUCCESS, name));
        }
    }

    private static void message(Component component) {
        Minecraft minecraft = Minecraft.getInstance();
        if (minecraft.player != null) {
            minecraft.player.sendSystemMessage(component);
        } else if (minecraft.gui != null) {
            minecraft.gui.getChat().addMessage(component);
        }
    }
}
