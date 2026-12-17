package ru.undermine.authmod.client.gui;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import net.minecraft.Util;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphics;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.components.EditBox;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.Style;
import net.minecraft.util.FormattedCharSequence;

import ru.undermine.authmod.auth.ApiEndpoints;
import ru.undermine.authmod.auth.AuthApiClient;
import ru.undermine.authmod.auth.AuthLog;
import ru.undermine.authmod.auth.DeviceIdProvider;
import ru.undermine.authmod.auth.LauncherTokenProvider;
import ru.undermine.authmod.auth.MessageConfig;
import ru.undermine.authmod.auth.SessionStore;
import ru.undermine.authmod.auth.TelegramLink;
import ru.undermine.authmod.client.AccountHints;
import ru.undermine.authmod.client.AuthMessages;
import ru.undermine.authmod.net.ClientAuth;

/**
 * In-game UnderMine account screen: sign in or create an account without the launcher.
 * The token is stored in {@code config/authmod-session.json} and used for server auth.
 */
public class AuthScreen extends Screen {
    private static final int COLOR_TEXT = 0xFFFFFF;
    private static final int COLOR_MUTED = 0xA0A0A0;

    private static int errorColor() {
        return MessageConfig.rgb(MessageConfig.Kind.ERROR);
    }

    private static int successColor() {
        return MessageConfig.rgb(MessageConfig.Kind.SUCCESS);
    }

    private final Screen parent;
    private EditBox loginBox;
    private EditBox passwordBox;
    private Button loginButton;
    private Button registerButton;
    private Button logoutButton;
    private Button closeButton;

    private EditBox codeBox;
    private Button confirmButton;
    private Button openTelegramButton;
    private Button copyCommandButton;
    private Button resendButton;
    private Button backButton;

    private Component status = Component.empty();
    private int statusColor = COLOR_MUTED;
    private boolean busy;

    private boolean verificationMode;
    private boolean verificationRegistration;
    private String challengeId = "";
    private String botLink = "";
    private String pendingLogin = "";

    public AuthScreen(Screen parent) {
        super(Component.translatable("authmod.auth.title"));
        this.parent = parent;
    }

    @Override
    protected void init() {
        int cx = this.width / 2;
        int top = this.height / 4;

        this.loginBox = new EditBox(this.font, cx - 100, top + 12, 200, 20,
                Component.translatable("authmod.auth.login_hint"));
        this.loginBox.setMaxLength(64);
        this.loginBox.setHint(Component.translatable("authmod.auth.login_hint"));
        addRenderableWidget(this.loginBox);

        this.passwordBox = new EditBox(this.font, cx - 100, top + 46, 200, 20,
                Component.translatable("authmod.auth.password_hint"));
        this.passwordBox.setMaxLength(72);
        this.passwordBox.setHint(Component.translatable("authmod.auth.password_hint"));
        this.passwordBox.setFormatter((value, cursor) ->
                FormattedCharSequence.forward("*".repeat(value.length()), Style.EMPTY));
        addRenderableWidget(this.passwordBox);

        this.loginButton = addRenderableWidget(Button.builder(
                        Component.translatable("authmod.auth.sign_in"), button -> signIn())
                .bounds(cx - 100, top + 84, 98, 20)
                .build());

        this.registerButton = addRenderableWidget(Button.builder(
                        Component.translatable("authmod.auth.register"), button -> register())
                .bounds(cx + 2, top + 84, 98, 20)
                .build());

        this.logoutButton = addRenderableWidget(Button.builder(
                        Component.translatable("authmod.auth.sign_out"), button -> signOut())
                .bounds(cx - 100, top + 110, 98, 20)
                .build());

        this.closeButton = addRenderableWidget(Button.builder(
                        Component.translatable("authmod.auth.close"), button -> onClose())
                .bounds(cx + 2, top + 110, 98, 20)
                .build());

        this.codeBox = new EditBox(this.font, cx - 100, top + 12, 200, 20,
                Component.translatable("authmod.auth.verify.code_hint"));
        this.codeBox.setMaxLength(6);
        this.codeBox.setHint(Component.translatable("authmod.auth.verify.code_hint"));
        this.codeBox.setFilter(value -> value.matches("\\d{0,6}"));
        addRenderableWidget(this.codeBox);

        this.confirmButton = addRenderableWidget(Button.builder(
                        Component.translatable("authmod.auth.verify.confirm"), button -> confirmCode())
                .bounds(cx - 100, top + 40, 98, 20)
                .build());

        this.resendButton = addRenderableWidget(Button.builder(
                        Component.translatable("authmod.auth.verify.resend"), button -> resend())
                .bounds(cx + 2, top + 40, 98, 20)
                .build());

        this.openTelegramButton = addRenderableWidget(Button.builder(
                        Component.translatable("authmod.auth.verify.open_telegram"), button -> openTelegram())
                .bounds(cx - 100, top + 66, 200, 20)
                .build());

        this.copyCommandButton = addRenderableWidget(Button.builder(
                        Component.translatable("authmod.auth.verify.copy_command"), button -> copyCommand())
                .bounds(cx - 100, top + 90, 98, 20)
                .build());

        this.backButton = addRenderableWidget(Button.builder(
                        Component.translatable("authmod.auth.verify.back"), button -> backToLogin())
                .bounds(cx + 2, top + 90, 98, 20)
                .build());

        this.status = Component.empty();
        this.statusColor = COLOR_MUTED;
        setVerificationMode(this.verificationMode);
        if (this.verificationMode) {
            setStatus(verificationStatus(), COLOR_MUTED);
        } else {
            refreshStatus();
        }
    }

    private void refreshStatus() {
        if (this.busy || this.logoutButton == null) {
            return;
        }
        SessionStore.Session session = SessionStore.load().orElse(null);
        if (session != null) {
            setStatus(Component.translatable("authmod.auth.signed_in", session.login()), successColor());
        } else if (LauncherTokenProvider.find().isPresent()) {
            setStatus(Component.translatable("authmod.auth.launcher_session"), COLOR_MUTED);
        } else {
            setStatus(Component.translatable("authmod.auth.not_signed_in"), COLOR_MUTED);
        }
        this.logoutButton.active = session != null;
    }

    private void setStatus(Component message, int color) {
        this.status = message;
        this.statusColor = color;
    }

    private Component verificationStatus() {
        return Component.translatable(this.verificationRegistration
                ? "authmod.auth.verify.created"
                : "authmod.auth.verify.waiting");
    }

    private void setBusy(boolean busy) {
        this.busy = busy;
        if (this.loginButton != null) {
            this.loginButton.active = !busy;
            this.registerButton.active = !busy;
            this.logoutButton.active = !busy && SessionStore.hasSession();
            this.closeButton.active = !busy;
        }
        if (this.codeBox != null) {
            this.codeBox.setEditable(!busy);
            this.confirmButton.active = !busy;
            this.openTelegramButton.active = !busy;
            this.copyCommandButton.active = !busy;
            this.resendButton.active = !busy;
            this.backButton.active = !busy;
        }
        if (busy) {
            setStatus(Component.translatable("authmod.auth.working"), COLOR_MUTED);
        }
    }

    private void setVerificationMode(boolean verification) {
        this.verificationMode = verification;
        if (this.loginBox == null) {
            return;
        }

        this.loginBox.visible = !verification;
        this.passwordBox.visible = !verification;
        this.loginButton.visible = !verification;
        this.registerButton.visible = !verification;
        this.logoutButton.visible = !verification;
        this.closeButton.visible = !verification;

        this.codeBox.visible = verification;
        this.confirmButton.visible = verification;
        this.openTelegramButton.visible = verification;
        this.copyCommandButton.visible = verification;
        this.resendButton.visible = verification;
        this.backButton.visible = verification;

        if (verification) {
            this.loginBox.setFocused(false);
            this.passwordBox.setFocused(false);
            this.codeBox.setFocused(true);
        } else {
            this.codeBox.setFocused(false);
            this.loginBox.setFocused(true);
        }
    }

    private void signIn() {
        if (this.busy) {
            return;
        }

        String login = this.loginBox.getValue().trim();
        String password = this.passwordBox.getValue();
        if (login.isEmpty() || password.isEmpty()) {
            setStatus(Component.translatable("authmod.auth.fill_fields"), errorColor());
            return;
        }

        setBusy(true);
        Minecraft minecraft = Minecraft.getInstance();
        AuthLog.LOGGER.info("[auth] Account screen login: login={}", login);
        AuthApiClient.loginAsync(login, password).whenComplete((response, error) ->
                minecraft.execute(() -> {
                    if (response != null && response.requiresVerification()) {
                        beginVerification(response, login, false);
                    } else {
                        finishAuth(response, error, false);
                    }
                }));
    }

    private void register() {
        if (this.busy) {
            return;
        }

        String login = this.loginBox.getValue().trim();
        String password = this.passwordBox.getValue();
        if (login.isEmpty() || password.isEmpty()) {
            setStatus(Component.translatable("authmod.auth.fill_fields"), errorColor());
            return;
        }

        int passwordBytes = password.getBytes(StandardCharsets.UTF_8).length;
        if (password.length() < 8 || passwordBytes > 72) {
            setStatus(Component.translatable("authmod.auth.password_policy"), errorColor());
            return;
        }

        setBusy(true);
        Minecraft minecraft = Minecraft.getInstance();
        DeviceIdProvider.Info device = DeviceIdProvider.info();
        AuthLog.LOGGER.info("[auth] Account screen registration: login={}, device={} ({})",
                login, AuthLog.mask(device.id()), device.source());
        AuthApiClient.registerAsync(login, password, device.id()).whenComplete((response, error) ->
                minecraft.execute(() -> {
                    if (response != null && response.requiresVerification()) {
                        beginVerification(response, login, true);
                    } else {
                        finishAuth(response, error, true);
                    }
                }));
    }

    private void beginVerification(AuthApiClient.AuthResponse response, String login, boolean registration) {
        if (!response.hasChallenge()) {
            setBusy(false);
            setStatus(Component.translatable("authmod.auth.verify.no_link"), errorColor());
            return;
        }

        this.challengeId = response.challengeId();
        this.botLink = response.botLink();
        this.pendingLogin = login;
        this.verificationRegistration = registration;
        this.codeBox.setValue("");
        setBusy(false);
        setVerificationMode(true);
        setStatus(verificationStatus(), COLOR_MUTED);
    }

    private void confirmCode() {
        if (this.busy) {
            return;
        }
        if (this.challengeId == null || this.challengeId.isBlank()) {
            setStatus(Component.translatable("authmod.auth.verify.no_link"), errorColor());
            return;
        }

        String code = this.codeBox.getValue().trim();
        if (!code.matches("\\d{6}")) {
            setStatus(Component.translatable("authmod.auth.verify.code_required"), errorColor());
            return;
        }

        setBusy(true);
        Minecraft minecraft = Minecraft.getInstance();
        AuthApiClient.confirmTelegramAsync(this.challengeId, code).whenComplete((response, error) ->
                minecraft.execute(() -> {
                    if (error != null || response == null || !response.success()) {
                        setBusy(false);
                        if (response != null && response.remainingAttempts() > 0) {
                            setStatus(Component.translatable(
                                    "authmod.auth.verify.invalid_code", response.remainingAttempts()), errorColor());
                        } else {
                            setStatus(AuthMessages.error(response), errorColor());
                        }
                        return;
                    }

                    boolean registration = this.verificationRegistration;
                    this.challengeId = "";
                    this.botLink = "";
                    setVerificationMode(false);
                    finishAuth(response, null, registration);
                }));
    }

    private void resend() {
        if (this.busy) {
            return;
        }
        if (this.challengeId == null || this.challengeId.isBlank()) {
            setStatus(Component.translatable("authmod.auth.verify.no_link"), errorColor());
            return;
        }

        setBusy(true);
        Minecraft minecraft = Minecraft.getInstance();
        AuthApiClient.resendTelegramAsync(this.challengeId).whenComplete((response, error) ->
                minecraft.execute(() -> {
                    setBusy(false);
                    if (error != null || response == null || !response.success()) {
                        setStatus(AuthMessages.error(response), errorColor());
                        return;
                    }

                    if (response.challengeId() != null && !response.challengeId().isBlank()) {
                        this.challengeId = response.challengeId();
                    }
                    if (response.botLink() != null && !response.botLink().isBlank()) {
                        this.botLink = response.botLink();
                    }
                    this.codeBox.setValue("");
                    setStatus(Component.translatable("authmod.auth.verify.resent"), successColor());
                }));
    }

    private void openTelegram() {
        if (this.botLink == null || this.botLink.isBlank()) {
            setStatus(Component.translatable("authmod.auth.verify.no_link"), errorColor());
            return;
        }

        String target = TelegramLink.appLink(this.botLink);
        if (target == null || target.isBlank()) {
            target = TelegramLink.safeWebLink(this.botLink);
        }
        if (target == null || target.isBlank()) {
            setStatus(Component.translatable("authmod.auth.verify.no_link"), errorColor());
            return;
        }
        try {
            Util.getPlatform().openUri(target);
        } catch (Exception e) {
            AuthLog.LOGGER.warn("[auth] Could not open the Telegram link: {}", e.toString());
            setStatus(Component.translatable("authmod.auth.verify.open_failed"), errorColor());
        }
    }

    private void copyCommand() {
        String command = TelegramLink.manualCommand(this.botLink);
        if (command == null || command.isBlank()) {
            setStatus(Component.translatable("authmod.auth.verify.no_link"), errorColor());
            return;
        }

        Minecraft minecraft = Minecraft.getInstance();
        if (minecraft != null) {
            minecraft.keyboardHandler.setClipboard(command);
        }
        setStatus(Component.translatable("authmod.auth.verify.command_copied"), successColor());
    }

    private void backToLogin() {
        setVerificationMode(false);
        this.challengeId = "";
        this.botLink = "";
        this.pendingLogin = "";
        this.codeBox.setValue("");
        refreshStatus();
    }

    private void finishAuth(AuthApiClient.AuthResponse response, Throwable error, boolean registration) {
        if (this.minecraft == null || this.minecraft.screen != this) {
            return;
        }
        setBusy(false);

        if (error != null) {
            AuthLog.LOGGER.error("[auth] Account screen authentication request failed", error);
            setStatus(Component.translatable("authmod.auth.request_failed",
                    String.valueOf(error.getMessage())), errorColor());
            return;
        }
        if (response == null || !response.success()) {
            if (registration && response != null
                    && (response.status() == 409 || "USERNAME_TAKEN".equalsIgnoreCase(response.errorCode()))) {
                AccountHints.remember(this.loginBox.getValue().trim());
                ClientAuth.sendAccountHint(true);
            }
            setStatus(AuthMessages.error(response), errorColor());
            return;
        }

        try {
            SessionStore.save(response.token(), response.login(), response.userId());
        } catch (IOException e) {
            AuthLog.LOGGER.error("[auth] Could not save the in-game session", e);
            setStatus(Component.translatable("authmod.auth.save_failed"), errorColor());
            return;
        }

        this.passwordBox.setValue("");
        boolean sent = ClientAuth.sendSessionToken(response.token());
        String name = response.login() == null || response.login().isBlank()
                ? this.loginBox.getValue().trim()
                : response.login();
        AccountHints.remember(name);
        AuthLog.LOGGER.info("[auth] Account screen success: login={}, userId={}, sentToServer={}",
                name, response.userId(), sent);
        setStatus(Component.translatable(
                registration ? "authmod.auth.registered" : "authmod.auth.logged_in", name), successColor());

        if (this.minecraft.player != null) {
            this.minecraft.player.displayClientMessage(
                    MessageConfig.client("chatLoggedIn", "authmod.auth.chat_logged_in", MessageConfig.Kind.SUCCESS, name),
                    false);
        }

        if (this.logoutButton != null) {
            this.logoutButton.active = true;
        }
    }

    private void signOut() {
        if (this.busy) {
            return;
        }
        if (!SessionStore.clear()) {
            AuthLog.LOGGER.warn("[auth] Could not remove the saved in-game session");
            setStatus(Component.translatable("authmod.auth.sign_out_failed"), errorColor());
            return;
        }
        AuthLog.LOGGER.info("[auth] Account screen sign out: launcherTokenPresent={}",
                LauncherTokenProvider.find().isPresent());
        if (LauncherTokenProvider.find().isPresent()) {
            setStatus(Component.translatable("authmod.auth.signed_out_external"), COLOR_MUTED);
        } else {
            setStatus(Component.translatable("authmod.auth.signed_out"), COLOR_MUTED);
        }
        if (this.logoutButton != null) {
            this.logoutButton.active = false;
        }
    }

    @Override
    public void render(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        super.render(graphics, mouseX, mouseY, partialTick);

        int cx = this.width / 2;
        int top = this.height / 4;

        graphics.drawCenteredString(this.font, this.title, cx, top - 30, COLOR_TEXT);
        if (this.verificationMode) {
            graphics.drawCenteredString(this.font, Component.translatable("authmod.auth.verify.title"),
                    cx, top - 14, COLOR_TEXT);
            graphics.drawString(this.font, Component.translatable("authmod.auth.verify.code"),
                    cx - 100, top, COLOR_MUTED, false);
            graphics.drawCenteredString(this.font, Component.translatable("authmod.auth.verify.hint"),
                    cx, top + 116, COLOR_MUTED);
        } else {
            graphics.drawString(this.font, Component.translatable("authmod.auth.login"),
                    cx - 100, top, COLOR_MUTED, false);
            graphics.drawString(this.font, Component.translatable("authmod.auth.password"),
                    cx - 100, top + 34, COLOR_MUTED, false);
        }

        if (!this.status.getString().isEmpty()) {
            graphics.drawCenteredString(this.font, this.status, cx, top + 140, this.statusColor);
        }

        graphics.drawCenteredString(this.font, Component.literal(ApiEndpoints.baseUrl()), cx, this.height - 30, 0x707070);
        graphics.drawCenteredString(this.font, Component.translatable("authmod.auth.hint"), cx, this.height - 18, 0x707070);
    }

    @Override
    public void onClose() {
        Minecraft minecraft = this.minecraft;
        if (minecraft != null) {
            minecraft.setScreen(this.parent);
        }
    }
}
