package ru.undermine.authmod.client;

import java.lang.reflect.Field;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.screens.ChatScreen;
import net.minecraft.network.chat.Component;
import net.neoforged.api.distmarker.Dist;
import net.neoforged.bus.api.SubscribeEvent;
import net.neoforged.fml.common.EventBusSubscriber;
import net.neoforged.neoforge.client.event.ClientChatEvent;
import net.neoforged.neoforge.client.event.ClientChatReceivedEvent;
import net.neoforged.neoforge.client.event.ClientPlayerNetworkEvent;
import net.neoforged.neoforge.client.event.ScreenEvent;
import net.neoforged.neoforge.network.PacketDistributor;

import ru.undermine.authmod.AuthMod;
import ru.undermine.authmod.chat.ChatChannel;
import ru.undermine.authmod.net.ChatChannelPayload;

/** Per-channel history, the selected send channel and the custom chat-screen hand-off. */
@EventBusSubscriber(modid = AuthMod.MODID, value = Dist.CLIENT)
public final class ChatChannelClient {
    private static final int MAX_HISTORY = 300;

    private static final Map<ChatChannel, Deque<Component>> HISTORY =
            new EnumMap<>(ChatChannel.class);
    private static final Deque<Component> ALL_HISTORY = new ArrayDeque<>();
    private static final Field CHAT_INITIAL = chatInitialField();

    private static ChatChannel selected = ChatChannel.GLOBAL;
    private static boolean showAll;

    static {
        for (ChatChannel channel : ChatChannel.values()) {
            HISTORY.put(channel, new ArrayDeque<>());
        }
    }

    private ChatChannelClient() {
    }

    public static ChatChannel selected() {
        return selected;
    }

    public static boolean showAll() {
        return showAll;
    }

    public static void select(ChatChannel channel) {
        if (channel == null) {
            return;
        }
        selected = channel;
        showAll = false;
        Minecraft minecraft = Minecraft.getInstance();
        if (minecraft.player != null) {
            minecraft.player.displayClientMessage(Component.translatable("authmod.chat.selected",
                    Component.translatable(channel.translationKey())), true);
        }
    }

    public static void showAll(boolean value) {
        showAll = value;
        Minecraft minecraft = Minecraft.getInstance();
        if (value && minecraft.player != null) {
            minecraft.player.displayClientMessage(
                    Component.translatable("authmod.chat.selected",
                            Component.translatable("authmod.chat.tab.all")), true);
        }
    }

    /** Snapshot copied for the screen; the live deques stay private. */
    public static List<Component> messages() {
        return List.copyOf(showAll ? ALL_HISTORY : HISTORY.get(selected));
    }

    @SubscribeEvent
    static void onChatReceived(ClientChatReceivedEvent event) {
        if (event instanceof ClientChatReceivedEvent.System system && system.isOverlay()) {
            return;
        }
        Component message = event.getMessage();
        if (message == null) {
            return;
        }
        ChatChannel channel = ChatChannel.byPrefix(message.getString());
        if (channel != null) {
            add(HISTORY.get(channel), message);
        } else {
            // System errors/notices should be visible in the channel the player is reading now.
            add(HISTORY.get(selected), message);
        }
        add(ALL_HISTORY, message);
    }

    @SubscribeEvent
    static void onScreenOpening(ScreenEvent.Opening event) {
        if (event.getNewScreen() != null && event.getNewScreen().getClass() == ChatScreen.class) {
            ChatScreen vanilla = (ChatScreen) event.getNewScreen();
            event.setNewScreen(new ChannelChatScreen(initialOf(vanilla)));
        }
    }

    @SubscribeEvent
    static void onLoggingOut(ClientPlayerNetworkEvent.LoggingOut event) {
        for (Deque<Component> history : HISTORY.values()) {
            history.clear();
        }
        ALL_HISTORY.clear();
        selected = ChatChannel.GLOBAL;
        showAll = false;
    }

    @SubscribeEvent
    static void onClientChat(ClientChatEvent event) {
        if (selected == ChatChannel.GLOBAL || event.getMessage().startsWith("/")) {
            return;
        }
        Minecraft minecraft = Minecraft.getInstance();
        if (minecraft.player == null || minecraft.getConnection() == null) {
            return;
        }
        if (!minecraft.getConnection().hasChannel(ChatChannelPayload.TYPE)) {
            minecraft.player.displayClientMessage(
                    Component.translatable("authmod.chat.unsupported"), true);
            return;
        }
        event.setCanceled(true);
        PacketDistributor.sendToServer(new ChatChannelPayload(selected.id(), event.getMessage()));
    }

    private static void add(Deque<Component> history, Component message) {
        if (history.size() >= MAX_HISTORY) {
            history.removeFirst();
        }
        history.addLast(message);
    }

    private static String initialOf(ChatScreen screen) {
        if (CHAT_INITIAL == null) {
            return "";
        }
        try {
            Object value = CHAT_INITIAL.get(screen);
            return value instanceof String text ? text : "";
        } catch (IllegalAccessException ignored) {
            return "";
        }
    }

    private static Field chatInitialField() {
        try {
            Field field = ChatScreen.class.getDeclaredField("initial");
            field.setAccessible(true);
            return field;
        } catch (NoSuchFieldException ignored) {
            return null;
        }
    }
}
