package ru.undermine.authmod.server;

import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import com.google.gson.JsonObject;

import net.minecraft.server.level.ServerPlayer;
import net.neoforged.bus.api.EventPriority;
import net.neoforged.bus.api.SubscribeEvent;
import net.neoforged.fml.common.EventBusSubscriber;
import net.neoforged.neoforge.event.ServerChatEvent;

import ru.undermine.authmod.AuthMod;
import ru.undermine.authmod.auth.ApiEndpoints;
import ru.undermine.authmod.auth.AuthLog;
import ru.undermine.authmod.auth.AuthServerConfig;
import ru.undermine.authmod.auth.ChatReportPayload;
import ru.undermine.authmod.auth.HttpJson;

/**
 * Reports authenticated in-game chat to the UnderMine API.
 *
 * <p>The listener runs at {@link EventPriority#LOWEST}, so chat canceled by the limbo
 * enforcement (or by another mod) is not reported. Sending is asynchronous and bounded:
 * if the API is slow or unreachable, the queue drops the oldest messages instead of
 * blocking the server thread or growing without limit.
 */
@EventBusSubscriber(modid = AuthMod.MODID)
public final class ServerChatReporter {
    private static final int MAX_QUEUE = 1024;
    private static final int MAX_MESSAGE_LENGTH = 1000;
    private static final String ENV_TOKEN = "UNDERMINE_CHAT_TOKEN";
    private static final String ENV_SERVER_ID = "UNDERMINE_CHAT_SERVER_ID";

    private static final BlockingQueue<ChatMessage> QUEUE = new ArrayBlockingQueue<>(MAX_QUEUE);
    private static final AtomicBoolean WORKER_STARTED = new AtomicBoolean();
    private static final AtomicBoolean CONFIG_WARNING = new AtomicBoolean();
    private static final AtomicBoolean SEND_WARNING = new AtomicBoolean();
    private static final AtomicLong DROPPED = new AtomicLong();

    private ServerChatReporter() {
    }

    private record ChatMessage(String playerUuid, String playerName, String message, long sentAt) {
    }

    @SubscribeEvent(priority = EventPriority.LOWEST)
    static void onChat(ServerChatEvent event) {
        if (!AuthServerConfig.CHAT_REPORT_ENABLED.get() || event.isCanceled()) {
            return;
        }

        ServerPlayer player = event.getPlayer();
        if (player == null) {
            return;
        }

        // Chat from a player still in the auth limbo is canceled before this listener runs;
        // this check also covers a listener ordering change or an auth-disabled server.
        if (AuthServerConfig.ENABLED.get() && !AuthState.isAuthenticated(player.getUUID())) {
            return;
        }

        String text = event.getRawText();
        if (text == null || text.isBlank()) {
            return;
        }
        if (text.length() > MAX_MESSAGE_LENGTH) {
            text = text.substring(0, MAX_MESSAGE_LENGTH);
        }

        if (!ensureConfigured()) {
            return;
        }

        startWorker();

        ChatMessage message = new ChatMessage(
                player.getUUID().toString(),
                player.getGameProfile().getName(),
                text,
                System.currentTimeMillis());

        if (!QUEUE.offer(message)) {
            long dropped = DROPPED.incrementAndGet();
            if (dropped == 1 || dropped % 100 == 0) {
                AuthLog.LOGGER.warn("[chat] Report queue is full; dropped {} messages", dropped);
            }
        }
    }

    private static boolean ensureConfigured() {
        if (serverId() > 0 && !token().isBlank()) {
            return true;
        }

        if (CONFIG_WARNING.compareAndSet(false, true)) {
            AuthLog.LOGGER.warn(
                    "[chat] Reporting is disabled: set chatReportServerId and chatReportToken (or {} / {})",
                    ENV_SERVER_ID, ENV_TOKEN);
        }
        return false;
    }

    private static void startWorker() {
        if (!WORKER_STARTED.compareAndSet(false, true)) {
            return;
        }

        Thread worker = new Thread(ServerChatReporter::run, "AuthMod-ChatReporter");
        worker.setDaemon(true);
        worker.start();
    }

    private static void run() {
        while (true) {
            try {
                send(QUEUE.take());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            } catch (Throwable t) {
                // A malformed config or a transient API failure must not kill the reporter.
                AuthLog.LOGGER.warn("[chat] Reporter loop failed: {}", t.toString());
            }
        }
    }

    private static void send(ChatMessage message) {
        String token = token();
        long serverId = serverId();
        if (token.isBlank() || serverId <= 0) {
            return;
        }

        String url = ApiEndpoints.join(
                AuthServerConfig.API_BASE_URL.get(),
                AuthServerConfig.CHAT_REPORT_ENDPOINT.get());
        JsonObject payload = ChatReportPayload.build(
                serverId, message.playerUuid(), message.playerName(), message.message(), message.sentAt());

        HttpJson.Response response = HttpJson.postAsync(
                url,
                null,
                payload.toString(),
                AuthServerConfig.CHAT_REPORT_TIMEOUT_SECONDS.get(),
                token).join();

        if (response.ok()) {
            SEND_WARNING.set(false);
            AuthLog.LOGGER.debug("[chat] Message reported: player={}, serverId={}",
                    message.playerName(), serverId);
            return;
        }

        if (SEND_WARNING.compareAndSet(false, true)) {
            AuthLog.LOGGER.warn(
                    "[chat] API rejected or did not receive the message: status={}, body={}, player={}",
                    response.status(), AuthLog.brief(response.body(), 200), message.playerName());
        } else {
            AuthLog.LOGGER.debug("[chat] Report failed: status={}, player={}",
                    response.status(), message.playerName());
        }
    }

    private static long serverId() {
        String fromEnv = System.getenv(ENV_SERVER_ID);
        if (fromEnv != null && !fromEnv.isBlank()) {
            try {
                return Long.parseLong(fromEnv.trim());
            } catch (NumberFormatException ignored) {
                // Fall back to the server config.
            }
        }
        return AuthServerConfig.CHAT_REPORT_SERVER_ID.get();
    }

    private static String token() {
        String fromEnv = System.getenv(ENV_TOKEN);
        if (fromEnv != null && !fromEnv.isBlank()) {
            return fromEnv.trim();
        }
        String configured = AuthServerConfig.CHAT_REPORT_TOKEN.get();
        return configured == null ? "" : configured.trim();
    }
}
