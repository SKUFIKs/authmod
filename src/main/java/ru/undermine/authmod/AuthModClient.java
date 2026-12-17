package ru.undermine.authmod;

import javax.annotation.Nullable;

import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.screens.PauseScreen;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.gui.screens.TitleScreen;
import net.minecraft.network.Connection;
import net.minecraft.network.chat.Component;

import net.neoforged.api.distmarker.Dist;
import net.neoforged.bus.api.SubscribeEvent;
import net.neoforged.fml.ModContainer;
import net.neoforged.fml.common.EventBusSubscriber;
import net.neoforged.fml.common.Mod;
import net.neoforged.fml.event.lifecycle.FMLClientSetupEvent;
import net.neoforged.neoforge.client.event.ClientPlayerNetworkEvent;
import net.neoforged.neoforge.client.event.RegisterClientCommandsEvent;
import net.neoforged.neoforge.client.event.ScreenEvent;
import net.neoforged.neoforge.client.gui.ConfigurationScreen;
import net.neoforged.neoforge.client.gui.IConfigScreenFactory;

import ru.undermine.authmod.auth.AuthConfig;
import ru.undermine.authmod.auth.AuthLog;
import ru.undermine.authmod.auth.ApiEndpoints;
import ru.undermine.authmod.auth.AuthGuard;
import ru.undermine.authmod.auth.DeviceIdProvider;
import ru.undermine.authmod.auth.MessageConfig;
import ru.undermine.authmod.auth.TokenInfo;
import ru.undermine.authmod.auth.TokenValidator;
import ru.undermine.authmod.client.AccountHints;
import ru.undermine.authmod.client.AuthCommands;
import ru.undermine.authmod.client.ChatChannelCommands;
import ru.undermine.authmod.client.gui.AuthScreen;
import ru.undermine.authmod.net.ClientAuth;

/**
 * Client entry point. When the server has the mod, it validates the token during the
 * configuration phase and this class only reports the result. For servers without the
 * mod the token is checked locally (presence, expiry) and against the API on join.
 */
@Mod(value = AuthMod.MODID, dist = Dist.CLIENT)
@EventBusSubscriber(modid = AuthMod.MODID, value = Dist.CLIENT)
public class AuthModClient {
    public AuthModClient(ModContainer container) {
        container.registerExtensionPoint(IConfigScreenFactory.class, ConfigurationScreen::new);
    }

    @SubscribeEvent
    static void onClientSetup(FMLClientSetupEvent event) {
        DeviceIdProvider.Info device = DeviceIdProvider.info();
        int knownAccounts = AccountHints.count();
        AuthLog.LOGGER.info("[auth] Client start: api={}, device={} ({})",
                ApiEndpoints.baseUrl(), AuthLog.mask(device.id()), device.source());
        AuthLog.LOGGER.info("[auth] Known accounts on this device: {}", knownAccounts);
        if (knownAccounts > 2) {
            AuthLog.LOGGER.info("[auth] Note: the API's default limit is 2 accounts per device; "
                    + "{} accounts were seen on this device", knownAccounts);
        }

        AuthGuard.Check check = AuthGuard.check();
        if (!check.ok()) {
            if (check.found() == null) {
                AuthLog.LOGGER.info("[auth] No token available (normal for a manual/Prism launch). "
                        + "Use /log <password> or /reg <password> <password>");
            } else {
                AuthLog.LOGGER.warn("[auth] Local token check failed: {}", check.failure().getString());
            }
            return;
        }
        if (check.found() == null || check.info() == null) {
            AuthLog.LOGGER.info("[auth] No token available. In-game commands: /log <password> or /reg <password> <password>");
            return;
        }

        TokenInfo info = check.info();
        AuthLog.LOGGER.info("[auth] Token: source={}, {}", check.found().source(), AuthLog.tokenSummary(info));
    }

    @SubscribeEvent
    static void onLoggingIn(ClientPlayerNetworkEvent.LoggingIn event) {
        // Singleplayer and the LAN host must never be locked out by the client-side checks.
        if (Minecraft.getInstance().hasSingleplayerServer()) {
            AuthLog.LOGGER.debug("[auth] Singleplayer/integrated server: client-side auth checks skipped");
            return;
        }

        AuthGuard.Check check = AuthGuard.check();

        // The server mod asked for and validated the token during the configuration phase;
        // it is the authority for this session.
        if (ClientAuth.handshakeCompleted()) {
            AuthLog.LOGGER.info("[auth] Server validated the token during configuration; client-side re-check skipped");
            if (check.ok() && check.info() != null && AuthConfig.NOTIFY_ON_JOIN.get()) {
                notifyJoin(check.info());
            }
            return;
        }

        if (!check.ok()) {
            AuthLog.LOGGER.warn("[auth] Joining rejected by local token check: {}", check.failure().getString());
            event.getConnection().disconnect(check.failure());
            return;
        }
        if (check.found() == null) {
            AuthLog.LOGGER.info("[auth] No token and requireToken=false; joining without client-side auth");
            return; // no token available and requireToken=false
        }
        AuthLog.LOGGER.debug("[auth] Validating token against API on join: source={}", check.found().source());
        scheduleRemoteValidation(event.getConnection(), check);
    }

    @SubscribeEvent
    static void onLoggingOut(ClientPlayerNetworkEvent.LoggingOut event) {
        AuthLog.LOGGER.debug("[auth] Logged out; resetting client auth session");
        ClientAuth.reset();
    }

    /**
     * Registers the local /log and /reg commands. They are executed on the client and are
     * never sent to the server, so passwords do not end up in server logs.
     */
    @SubscribeEvent
    static void onRegisterClientCommands(RegisterClientCommandsEvent event) {
        AuthCommands.register(event.getDispatcher());
        ChatChannelCommands.register(event.getDispatcher());
    }

    /**
     * Adds the account button to the title screen and the pause menu.
     */
    @SubscribeEvent
    static void onScreenInit(ScreenEvent.Init.Post event) {
        Screen screen = event.getScreen();
        if (!(screen instanceof TitleScreen) && !(screen instanceof PauseScreen)) {
            return;
        }

        event.addListener(Button.builder(
                        Component.translatable("authmod.button.account"),
                        button -> Minecraft.getInstance().setScreen(new AuthScreen(screen)))
                .bounds(screen.width - 124, screen.height - 24, 120, 20)
                .build());
    }

    private static void scheduleRemoteValidation(Connection connection, AuthGuard.Check check) {
        TokenInfo info = check.info();
        if (info == null) {
            return;
        }
        TokenValidator.validateAsync(info.token()).whenComplete((result, error) ->
                Minecraft.getInstance().execute(() -> {
                    if (error != null) {
                        AuthLog.LOGGER.error("[auth] Token validation failed unexpectedly", error);
                        onValidationFinished(connection, new TokenValidator.Result(
                                TokenValidator.Outcome.ERROR, String.valueOf(error), "", ""), check);
                        return;
                    }
                    onValidationFinished(connection, result, check);
                }));
    }

    private static void onValidationFinished(@Nullable Connection connection, TokenValidator.Result result, AuthGuard.Check check) {
        String detail = result.errorCode() == null || result.errorCode().isBlank()
                ? result.message()
                : result.errorCode() + ": " + result.message();

        switch (result.outcome()) {
            case INVALID -> {
                AuthLog.LOGGER.warn("[auth] The API rejected the bearer token: {}", detail);
                if (AuthConfig.DISCONNECT_WHEN_INVALID.get()) {
                    disconnect(connection, MessageConfig.client("tokenInvalid", "message.authmod.token_invalid", MessageConfig.Kind.ERROR));
                }
            }
            case ERROR -> {
                AuthLog.LOGGER.warn("[auth] The token could not be validated: {}", result.message());
                if (AuthConfig.DISCONNECT_ON_VALIDATION_ERROR.get()) {
                    disconnect(connection, MessageConfig.client("validationUnavailable", "message.authmod.validation_unavailable", MessageConfig.Kind.WARNING));
                }
            }
            case VALID -> {
                TokenInfo info = check.info();
                AuthLog.LOGGER.info("[auth] The API accepted the bearer token for {}", info == null ? null : info.name());
                if (AuthConfig.NOTIFY_ON_JOIN.get() && info != null) {
                    notifyJoin(info);
                }
            }
        }
    }

    private static void notifyJoin(TokenInfo info) {
        Minecraft minecraft = Minecraft.getInstance();
        if (minecraft.gui == null || minecraft.player == null) {
            return;
        }
        minecraft.gui.getChat().addMessage(joinMessage(info));
    }

    private static Component joinMessage(TokenInfo info) {
        String name = info.name() == null ? "?" : info.name();
        if (info.hasExpiry()) {
            return MessageConfig.client("joinValidated", "message.authmod.join_validated",
                MessageConfig.Kind.SUCCESS, name, info.formattedExpiry());
        }
        return MessageConfig.client("joinValidatedNoExpiry", "message.authmod.join_validated_no_expiry",
                MessageConfig.Kind.SUCCESS, name);
    }

    private static void disconnect(@Nullable Connection connection, Component reason) {
        if (connection != null && connection.isConnected()) {
            connection.disconnect(reason);
        } else {
            // The connection is already gone; return to the main menu as a fallback.
            Minecraft.getInstance().disconnect();
        }
    }
}
