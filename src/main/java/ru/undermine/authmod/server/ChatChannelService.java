package ru.undermine.authmod.server;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

import net.minecraft.ChatFormatting;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.MutableComponent;
import net.minecraft.network.chat.Style;
import net.minecraft.network.chat.TextColor;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.world.scores.PlayerTeam;
import net.neoforged.bus.api.EventPriority;
import net.neoforged.bus.api.SubscribeEvent;
import net.neoforged.fml.common.EventBusSubscriber;
import net.neoforged.neoforge.event.ServerChatEvent;
import net.neoforged.neoforge.event.entity.player.PlayerEvent;
import net.neoforged.neoforge.event.server.ServerStoppedEvent;
import net.neoforged.neoforge.network.handling.IPayloadContext;

import ru.undermine.authmod.AuthMod;
import ru.undermine.authmod.auth.AuthServerConfig;
import ru.undermine.authmod.chat.ChatChannel;
import ru.undermine.authmod.net.ChatChannelPayload;

/**
 * Server side of the local/country/admin chat channels.
 *
 * <p>Global messages still travel through vanilla chat (and keep working with the
 * existing chat reporter); this class only prefixes them with {@code [G]}. The other
 * channels use a small client-to-server payload and are broadcast here.
 */
@EventBusSubscriber(modid = AuthMod.MODID)
public final class ChatChannelService {
    private static final int MAX_MESSAGE_LENGTH = 256;
    private static final long CHANNEL_COOLDOWN_MILLIS = 500L;
    private static final Map<UUID, Long> LAST_CHANNEL_MESSAGE = new ConcurrentHashMap<>();
    private static UUID lastAdminRequester;

    private ChatChannelService() {
    }

    /** Adds the [G] marker to normal vanilla chat. */
    @SubscribeEvent(priority = EventPriority.LOW)
    static void onGlobalChat(ServerChatEvent event) {
        if (event.isCanceled()) {
            return;
        }
        event.setMessage(format(event.getPlayer(), ChatChannel.GLOBAL, event.getRawText()));
    }

    public static void handle(ChatChannelPayload payload, IPayloadContext context) {
        if (!(context.player() instanceof ServerPlayer player)) {
            return;
        }
        ChatChannel channel = ChatChannel.byId(payload.channel());
        // Global chat must go through vanilla ServerChatEvent so moderation and reporting still apply.
        if (channel == null || channel == ChatChannel.GLOBAL) {
            return;
        }
        if (AuthServerConfig.ENABLED.get() && !AuthState.isAuthenticated(player.getUUID())) {
            player.sendSystemMessage(Component.translatable("authmod.chat.auth_required"));
            return;
        }
        String message = payload.message() == null ? "" : payload.message()
                .replace('\n', ' ')
                .replace('\r', ' ')
                .trim();
        if (message.isEmpty()) {
            return;
        }
        if (message.length() > MAX_MESSAGE_LENGTH) {
            message = message.substring(0, MAX_MESSAGE_LENGTH);
        }
        if (!cooldownDue(player.getUUID())) {
            return;
        }

        Component line = format(player, channel, message);
        switch (channel) {
            case GLOBAL -> broadcast(player, line);
            case LOCAL -> broadcastLocal(player, line);
            case COUNTRY -> broadcastCountry(player, line);
            case ADMIN -> broadcastAdmin(player, line);
        }
    }

    @SubscribeEvent
    static void onLoggedOut(PlayerEvent.PlayerLoggedOutEvent event) {
        if (event.getEntity() instanceof ServerPlayer player) {
            UUID playerId = player.getUUID();
            LAST_CHANNEL_MESSAGE.remove(playerId);
            if (playerId.equals(lastAdminRequester)) {
                lastAdminRequester = null;
            }
        }
    }

    @SubscribeEvent
    static void onServerStopped(ServerStoppedEvent event) {
        LAST_CHANNEL_MESSAGE.clear();
        lastAdminRequester = null;
    }

    private static boolean cooldownDue(UUID playerId) {
        long now = System.currentTimeMillis();
        Long last = LAST_CHANNEL_MESSAGE.get(playerId);
        if (last != null && now - last < CHANNEL_COOLDOWN_MILLIS) {
            return false;
        }
        LAST_CHANNEL_MESSAGE.put(playerId, now);
        return true;
    }

    private static void broadcast(ServerPlayer sender, Component line) {
        for (ServerPlayer recipient : sender.getServer().getPlayerList().getPlayers()) {
            recipient.sendSystemMessage(line);
        }
    }

    private static void broadcastLocal(ServerPlayer sender, Component line) {
        double radius = AuthServerConfig.CHAT_LOCAL_RADIUS.get();
        double radiusSq = radius * radius;
        for (ServerPlayer recipient : sender.serverLevel().players()) {
            if (recipient == sender || recipient.distanceToSqr(sender) <= radiusSq) {
                recipient.sendSystemMessage(line);
            }
        }
    }

    private static void broadcastCountry(ServerPlayer sender, Component line) {
        PlayerTeam team = sender.getTeam();
        if (team == null) {
            sender.sendSystemMessage(Component.translatable("authmod.chat.no_country"));
            return;
        }
        for (ServerPlayer recipient : sender.getServer().getPlayerList().getPlayers()) {
            PlayerTeam recipientTeam = recipient.getTeam();
            if (recipientTeam != null && recipientTeam.getName().equals(team.getName())) {
                recipient.sendSystemMessage(line);
            }
        }
    }

    /**
     * Admin is an appeal/support channel: every player may write, but only OPs see it.
     * An OP reply is delivered to the other OPs and to the last player who asked.
     */
    private static void broadcastAdmin(ServerPlayer sender, Component line) {
        List<ServerPlayer> operators = new ArrayList<>();
        for (ServerPlayer player : sender.getServer().getPlayerList().getPlayers()) {
            if (player.hasPermissions(2)) {
                operators.add(player);
            }
        }
        if (operators.isEmpty()) {
            sender.sendSystemMessage(Component.translatable("authmod.chat.no_admins"));
            return;
        }

        Set<ServerPlayer> recipients = new LinkedHashSet<>(operators);
        if (sender.hasPermissions(2)) {
            if (lastAdminRequester != null) {
                ServerPlayer requester = sender.getServer().getPlayerList().getPlayer(lastAdminRequester);
                if (requester != null) {
                    recipients.add(requester);
                }
            }
        } else {
            lastAdminRequester = sender.getUUID();
            recipients.add(sender);
        }
        for (ServerPlayer recipient : recipients) {
            recipient.sendSystemMessage(line);
        }
    }

    private static Component format(ServerPlayer player, ChatChannel channel, String message) {
        PlayerTeam team = player.getTeam();
        ChatFormatting nameColor = team == null || team.getColor() == null
                ? ChatFormatting.WHITE : team.getColor();
        return prefix(channel)
                .append(Component.literal(player.getGameProfile().getName())
                        .withStyle(Style.EMPTY.withColor(nameColor)))
                .append(Component.literal(" » ").withStyle(ChatFormatting.DARK_GRAY))
                .append(Component.literal(message));
    }

    private static MutableComponent prefix(ChatChannel channel) {
        return Component.literal("[" + channel.prefix() + "] ")
                .withStyle(Style.EMPTY.withColor(TextColor.fromRgb(channel.color() & 0xFFFFFF)));
    }
}
