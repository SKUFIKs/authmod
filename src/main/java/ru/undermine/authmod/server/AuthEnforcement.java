package ru.undermine.authmod.server;

import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

import net.minecraft.network.chat.ClickEvent;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.MutableComponent;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.world.effect.MobEffectInstance;
import net.minecraft.world.effect.MobEffects;
import net.minecraft.world.entity.player.Player;
import net.minecraft.world.item.ItemStack;
import net.minecraft.world.phys.Vec3;

import net.neoforged.bus.api.ICancellableEvent;
import net.neoforged.bus.api.SubscribeEvent;
import net.neoforged.fml.common.EventBusSubscriber;
import net.neoforged.neoforge.common.util.TriState;
import net.neoforged.neoforge.event.CommandEvent;
import net.neoforged.neoforge.event.ServerChatEvent;
import net.neoforged.neoforge.event.entity.item.ItemTossEvent;
import net.neoforged.neoforge.event.entity.living.LivingIncomingDamageEvent;
import net.neoforged.neoforge.event.entity.player.AttackEntityEvent;
import net.neoforged.neoforge.event.entity.player.ItemEntityPickupEvent;
import net.neoforged.neoforge.event.entity.player.PlayerEvent;
import net.neoforged.neoforge.event.entity.player.PlayerInteractEvent;
import net.neoforged.neoforge.event.level.BlockEvent;
import net.neoforged.neoforge.event.server.ServerStartingEvent;
import net.neoforged.neoforge.event.server.ServerStoppedEvent;
import net.neoforged.neoforge.event.tick.ServerTickEvent;
import net.neoforged.neoforge.event.tick.PlayerTickEvent;

import ru.undermine.authmod.AuthMod;
import ru.undermine.authmod.auth.AuthLog;
import ru.undermine.authmod.auth.AuthServerConfig;
import ru.undermine.authmod.auth.MessageConfig;
import ru.undermine.authmod.auth.ServerAuthKeyRegistrar;
import ru.undermine.authmod.auth.ServerIdentity;
import ru.undermine.authmod.auth.ServerIdentityProvider;
import ru.undermine.authmod.net.ServerAuth;

/**
 * Applies the "limbo" state to players who have not authenticated yet: frozen position,
 * blindness, blocked chat/commands and protected inventory (no pickup, toss, use, attack).
 * Players authenticate with /log or /reg; the client then sends the token over the
 * encrypted session channel.
 */
@EventBusSubscriber(modid = AuthMod.MODID)
public final class AuthEnforcement {
    private static final Set<UUID> READDING = ConcurrentHashMap.newKeySet();

    private AuthEnforcement() {
    }

    private static boolean restricted(Player player) {
        if (!(player instanceof ServerPlayer serverPlayer)
                || !AuthServerConfig.ENABLED.get()
                || AuthState.isAuthenticated(serverPlayer.getUUID())) {
            return false;
        }
        if (serverPlayer.server.isDedicatedServer() || AuthServerConfig.ENFORCE_ON_INTEGRATED_SERVER.get()) {
            return true;
        }
        // In singleplayer/LAN the local host stays unrestricted by default, but remote LAN guests do not.
        return !serverPlayer.server.isSingleplayerOwner(serverPlayer.getGameProfile());
    }

    @SubscribeEvent
    static void onLoggedIn(PlayerEvent.PlayerLoggedInEvent event) {
        if (event.getEntity() instanceof ServerPlayer player && restricted(player)) {
            enterLimbo(player);
            AuthLog.LOGGER.info("[auth] Player entered limbo: player={}, uuid={}, timeout={}s",
                    player.getGameProfile().getName(), player.getUUID(),
                    AuthServerConfig.AUTH_TIMEOUT_SECONDS.get());

            Component notice = AuthState.takeNotice(player.getUUID());
            if (notice != null) {
                player.sendSystemMessage(notice);
                // Do not send a second, generic reminder in the same tick.
                AuthState.markReminder(player.getUUID());
            } else {
                sendReminder(player);
            }
        }
    }

    @SubscribeEvent
    static void onLoggedOut(PlayerEvent.PlayerLoggedOutEvent event) {
        if (event.getEntity() instanceof ServerPlayer player) {
            AuthState.clear(player.getUUID());
            ServerAuth.clearConnection(player.connection.getConnection());
        }
    }

    @SubscribeEvent
    static void onRespawn(PlayerEvent.PlayerRespawnEvent event) {
        if (event.getEntity() instanceof ServerPlayer player && restricted(player)) {
            AuthState.anchor(player);
            blind(player);
            sendReminder(player);
        }
    }

    @SubscribeEvent
    static void onChangedDimension(PlayerEvent.PlayerChangedDimensionEvent event) {
        if (event.getEntity() instanceof ServerPlayer player && restricted(player)) {
            AuthState.anchor(player);
            blind(player);
            sendReminder(player);
        }
    }

    @SubscribeEvent
    static void onServerStopped(ServerStoppedEvent event) {
        AuthState.clearAll();
        ServerAuth.clearAllSessions();
    }

    @SubscribeEvent
    static void onServerStarting(ServerStartingEvent event) {
        if (ServerIdentityProvider.isProofConfigured()) {
            // Generate/load the Ed25519 key, then automatically register its public part in the API.
            ServerIdentity identity = ServerIdentityProvider.getIfConfigured();
            ServerAuthKeyRegistrar.registerIfConfigured(identity);
        }
    }

    @SubscribeEvent
    static void onServerTick(ServerTickEvent.Post event) {
        ServerAuth.serverTick(event.getServer());
    }

    @SubscribeEvent
    static void onPlayerTick(PlayerTickEvent.Post event) {
        if (!(event.getEntity() instanceof ServerPlayer player) || !restricted(player)) {
            return;
        }

        freeze(player);

        if (player.tickCount % 20 == 0) {
            if (checkTimeout(player)) {
                return;
            }
            blind(player);
            sendCountdown(player);
        }

        if (AuthState.reminderDue(player.getUUID(), AuthServerConfig.REMINDER_SECONDS.get())) {
            sendReminder(player);
        }
    }

    @SubscribeEvent
    static void onChat(ServerChatEvent event) {
        if (restricted(event.getPlayer())) {
            event.setCanceled(true);
            sendBlocked(event.getPlayer());
        }
    }

    @SubscribeEvent
    static void onCommand(CommandEvent event) {
        if (event.getParseResults().getContext().getSource().getEntity() instanceof ServerPlayer player
                && restricted(player)) {
            event.setCanceled(true);
            sendBlocked(player);
        }
    }

    @SubscribeEvent
    static void onItemToss(ItemTossEvent event) {
        if (!restricted(event.getPlayer())) {
            return;
        }

        Player player = event.getPlayer();
        if (!READDING.add(player.getUUID())) {
            // Already restoring a stack: allow the overflow drop to avoid an infinite loop.
            return;
        }
        event.setCanceled(true);
        try {
            ItemStack stack = event.getEntity().getItem().copy();
            if (!player.getInventory().add(stack)) {
                player.getInventory().placeItemBackInInventory(stack);
            }
            if (player instanceof ServerPlayer serverPlayer) {
                serverPlayer.inventoryMenu.broadcastChanges();
            }
        } finally {
            READDING.remove(player.getUUID());
        }
        if (player instanceof ServerPlayer serverPlayer) {
            sendBlocked(serverPlayer);
        }
    }

    @SubscribeEvent
    static void onItemPickup(ItemEntityPickupEvent.Pre event) {
        if (restricted(event.getPlayer())) {
            event.setCanPickup(TriState.FALSE);
            if (event.getPlayer() instanceof ServerPlayer player) {
                sendBlocked(player);
            }
        }
    }

    @SubscribeEvent
    static void onRightClickBlock(PlayerInteractEvent.RightClickBlock event) {
        blockInteraction(event, event.getEntity());
    }

    @SubscribeEvent
    static void onRightClickItem(PlayerInteractEvent.RightClickItem event) {
        blockInteraction(event, event.getEntity());
    }

    @SubscribeEvent
    static void onEntityInteract(PlayerInteractEvent.EntityInteract event) {
        blockInteraction(event, event.getEntity());
    }

    @SubscribeEvent
    static void onEntityInteractSpecific(PlayerInteractEvent.EntityInteractSpecific event) {
        blockInteraction(event, event.getEntity());
    }

    @SubscribeEvent
    static void onLeftClickBlock(PlayerInteractEvent.LeftClickBlock event) {
        blockInteraction(event, event.getEntity());
    }

    private static void blockInteraction(ICancellableEvent event, Player player) {
        if (restricted(player)) {
            event.setCanceled(true);
            if (player instanceof ServerPlayer serverPlayer) {
                sendBlocked(serverPlayer);
            }
        }
    }

    @SubscribeEvent
    static void onAttack(AttackEntityEvent event) {
        if (restricted(event.getEntity())) {
            event.setCanceled(true);
            if (event.getEntity() instanceof ServerPlayer player) {
                sendBlocked(player);
            }
        }
    }

    @SubscribeEvent
    static void onBlockBreak(BlockEvent.BreakEvent event) {
        if (restricted(event.getPlayer())) {
            event.setCanceled(true);
            if (event.getPlayer() instanceof ServerPlayer player) {
                sendBlocked(player);
            }
        }
    }

    @SubscribeEvent
    static void onIncomingDamage(LivingIncomingDamageEvent event) {
        if (event.getEntity() instanceof ServerPlayer player && restricted(player)) {
            event.setCanceled(true);
        }
    }

    // --- helpers ------------------------------------------------------------

    private static void enterLimbo(ServerPlayer player) {
        AuthState.anchor(player);
        blind(player);
        player.setDeltaMovement(Vec3.ZERO);
        player.resetFallDistance();

        int timeoutSeconds = AuthServerConfig.AUTH_TIMEOUT_SECONDS.get();
        if (timeoutSeconds > 0) {
            AuthState.setDeadline(player.getUUID(), System.currentTimeMillis() + timeoutSeconds * 1000L);
        } else {
            AuthState.clearDeadline(player.getUUID());
        }
    }

    /**
     * @return true when the player was disconnected because the auth timer expired
     */
    private static boolean checkTimeout(ServerPlayer player) {
        int timeoutSeconds = AuthServerConfig.AUTH_TIMEOUT_SECONDS.get();
        if (timeoutSeconds <= 0) {
            return false;
        }

        long remaining = AuthState.remainingSeconds(player.getUUID());
        if (remaining != 0) {
            return false;
        }

        AuthLog.LOGGER.info("[auth] Player disconnected: authentication timeout ({} s), player={}",
                timeoutSeconds, player.getGameProfile().getName());
        AuthState.clear(player.getUUID());
        player.connection.disconnect(MessageConfig.server("timeout", "message.authmod.auth_timeout",
                MessageConfig.Kind.ERROR, timeoutSeconds));
        return true;
    }

    private static void sendCountdown(ServerPlayer player) {
        int timeoutSeconds = AuthServerConfig.AUTH_TIMEOUT_SECONDS.get();
        if (timeoutSeconds <= 0) {
            return;
        }

        long remaining = AuthState.remainingSeconds(player.getUUID());
        if (remaining < 0) {
            return;
        }

        boolean known = AuthState.hasAccountHint(player.getUUID());
        String key = known ? "countdownLogin" : "countdownRegister";
        String translation = known ? "authmod.auth.countdown.login" : "authmod.auth.countdown.register";
        MessageConfig.Kind kind = remaining <= 10 ? MessageConfig.Kind.ERROR : MessageConfig.Kind.INFO;
        player.displayClientMessage(MessageConfig.server(key, translation, kind, remaining), true);
    }

    private static void freeze(ServerPlayer player) {
        Vec3 anchor = AuthState.anchor(player.getUUID());
        if (anchor == null) {
            AuthState.anchor(player);
            anchor = player.position();
        }

        player.setDeltaMovement(Vec3.ZERO);
        player.resetFallDistance();

        if (player.position().distanceToSqr(anchor) > 0.01D) {
            player.connection.teleport(anchor.x, anchor.y, anchor.z, player.getYRot(), player.getXRot());
        }
    }

    private static void blind(ServerPlayer player) {
        player.addEffect(new MobEffectInstance(MobEffects.BLINDNESS, 80, 0, false, false, false));
    }

    public static void clearBlindness(ServerPlayer player) {
        player.removeEffect(MobEffects.BLINDNESS);
    }

    private static void sendReminder(ServerPlayer player) {
        AuthState.markReminder(player.getUUID());
        boolean known = AuthState.hasAccountHint(player.getUUID());
        String chatKey = known ? "loginReminder" : "registerReminder";
        String chatTranslation = known
                ? "authmod.auth.reminder.chat.login"
                : "authmod.auth.reminder.chat.register";
        String barKey = known ? "actionBarLogin" : "actionBarRegister";
        String barTranslation = known
                ? "authmod.auth.reminder.actionbar.login"
                : "authmod.auth.reminder.actionbar.register";
        String suggestion = known ? "/login " : "/register ";

        long remaining = AuthState.remainingSeconds(player.getUUID());
        int timeoutSeconds = AuthServerConfig.AUTH_TIMEOUT_SECONDS.get();
        MessageConfig.Kind kind = timeoutSeconds > 0 && remaining >= 0 && remaining <= 10
                ? MessageConfig.Kind.ERROR
                : MessageConfig.Kind.INFO;

        MutableComponent chat = MessageConfig.server(chatKey, chatTranslation, kind).copy();
        if (timeoutSeconds > 0 && remaining >= 0) {
            chat.append(Component.literal(" "))
                    .append(MessageConfig.server("reminderTime", "authmod.auth.reminder.time", kind, remaining));
        }

        chat.withStyle(style -> style.withClickEvent(new ClickEvent(ClickEvent.Action.SUGGEST_COMMAND, suggestion)));
        player.sendSystemMessage(chat);
        player.displayClientMessage(MessageConfig.server(barKey, barTranslation, kind), true);
    }

    private static void sendBlocked(ServerPlayer player) {
        if (AuthState.blockedNoticeDue(player.getUUID())) {
            player.displayClientMessage(MessageConfig.server("blocked", "authmod.auth.blocked", MessageConfig.Kind.ERROR), true);
        }
    }
}
