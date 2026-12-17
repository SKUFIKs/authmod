package ru.undermine.authmod.net;

import net.minecraft.network.chat.Component;
import net.minecraft.network.protocol.configuration.ServerConfigurationPacketListener;
import net.minecraft.server.network.ServerCommonPacketListenerImpl;
import net.neoforged.fml.loading.FMLEnvironment;
import net.neoforged.neoforge.network.event.RegisterConfigurationTasksEvent;
import net.neoforged.neoforge.network.event.RegisterPayloadHandlersEvent;
import net.neoforged.neoforge.network.handling.IPayloadContext;
import net.neoforged.neoforge.network.registration.PayloadRegistrar;

import ru.undermine.authmod.AuthMod;
import ru.undermine.authmod.auth.AuthLog;
import ru.undermine.authmod.auth.AuthServerConfig;
import ru.undermine.authmod.auth.MessageConfig;
import ru.undermine.authmod.auth.ServerIdentity;
import ru.undermine.authmod.auth.ServerIdentityProvider;
import ru.undermine.authmod.server.AuthState;
import ru.undermine.authmod.server.ChatChannelService;

/**
 * Registers the authentication payloads (configuration phase) and the configuration
 * task that gates the connection until the bearer token is validated.
 */
public final class AuthNetwork {
    private static final String PROTOCOL_VERSION = "3";

    private AuthNetwork() {
    }

    public static void registerPayloads(RegisterPayloadHandlersEvent event) {
        PayloadRegistrar registrar = event.registrar(PROTOCOL_VERSION);
        registrar.commonToClient(
                AuthChallengePayload.TYPE,
                AuthChallengePayload.STREAM_CODEC,
                AuthNetwork::handleChallenge);
        registrar.commonToServer(
                AuthTokenPayload.TYPE,
                AuthTokenPayload.STREAM_CODEC,
                ServerAuth::handleToken);
        registrar.playToServer(
                AuthSessionChallengeRequestPayload.TYPE,
                AuthSessionChallengeRequestPayload.STREAM_CODEC,
                ServerAuth::handleSessionChallengeRequest);
        // /log and /reg send a token obtained after the player is already in the world.
        registrar.playToServer(
                AuthSessionPayload.TYPE,
                AuthSessionPayload.STREAM_CODEC,
                ServerAuth::handleSessionToken);
        registrar.playToServer(
                AuthAccountHintPayload.TYPE,
                AuthAccountHintPayload.STREAM_CODEC,
                ServerAuth::handleAccountHint);
        registrar.playToServer(
                ChatChannelPayload.TYPE,
                ChatChannelPayload.STREAM_CODEC,
                ChatChannelService::handle);
    }

    public static void registerConfigurationTasks(RegisterConfigurationTasksEvent event) {
        if (!AuthServerConfig.ENABLED.get()) {
            return;
        }

        ServerConfigurationPacketListener listener = event.getListener();
        boolean clientHasMod = listener.hasChannel(AuthChallengePayload.TYPE)
                && listener.hasChannel(AuthTokenPayload.TYPE);

        if (clientHasMod) {
            ServerIdentity identity = ServerIdentityProvider.getIfConfigured();
            if (ServerIdentityProvider.isProofConfigured() && identity == null) {
                AuthLog.LOGGER.error("[auth] Rejecting client: serverId is configured but the proof identity could not be loaded");
                listener.getConnection().disconnect(MessageConfig.server("handshakeFailed",
                        "message.authmod.server_handshake_failed", MessageConfig.Kind.ERROR));
                return;
            }
            event.register(new AuthConfigurationTask(listener.getConnection(), identity));
            return;
        }

        if (!AuthServerConfig.ALLOW_CLIENTS_WITHOUT_MOD.get()) {
            AuthLog.LOGGER.warn("[auth] Rejecting a client that does not have the UnderMine Auth mod installed");
            listener.getConnection().disconnect(MessageConfig.server("clientMissingMod",
                    "message.authmod.server_client_missing_mod", MessageConfig.Kind.ERROR));
            return;
        }

        // A no-mod client cannot authenticate: always start it from a clean unauthenticated state.
        if (listener instanceof ServerCommonPacketListenerImpl common && common.getOwner() != null) {
            AuthState.clear(common.getOwner().getId());
        }
    }

    private static void handleChallenge(AuthChallengePayload payload, IPayloadContext context) {
        // Client only: encrypt the launcher/session token for this server.
        if (FMLEnvironment.dist.isClient()) {
            ClientAuth.onChallenge(payload, context);
        }
    }
}

