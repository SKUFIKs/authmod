package ru.undermine.authmod.net;

import java.security.GeneralSecurityException;
import java.util.function.Consumer;

import javax.annotation.Nullable;

import net.minecraft.network.Connection;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.resources.ResourceLocation;
import net.minecraft.server.network.ConfigurationTask;
import net.neoforged.neoforge.network.configuration.ICustomConfigurationTask;

import ru.undermine.authmod.AuthMod;
import ru.undermine.authmod.auth.ServerIdentity;

/**
 * Configuration task that runs before the player joins the world: the server sends an
 * ephemeral key, the client answers with the encrypted bearer token and the connection
 * is only allowed to continue after {@link ServerAuth} has validated it.
 */
public final class AuthConfigurationTask implements ICustomConfigurationTask {
    public static final ConfigurationTask.Type TYPE =
            new ConfigurationTask.Type(ResourceLocation.fromNamespaceAndPath(AuthMod.MODID, "authenticate"));

    private final Connection connection;
    private final AuthCrypto.PendingHandshake handshake;
    @Nullable
    private final ServerIdentity identity;

    public AuthConfigurationTask(Connection connection, @Nullable ServerIdentity identity) {
        this.connection = connection;
        this.handshake = AuthCrypto.newHandshake();
        this.identity = identity;
    }

    @Override
    public void run(Consumer<CustomPacketPayload> sender) {
        sender.accept(prepareChallenge(connection, identity, handshake));
    }

    /**
     * Registers the pending handshake and builds the challenge payload for the configured mode.
     */
    public static AuthChallengePayload prepareChallenge(Connection connection, @Nullable ServerIdentity identity,
                                                        AuthCrypto.PendingHandshake handshake) {
        int protocolVersion = identity == null ? AuthCrypto.LEGACY_PROTOCOL_VERSION : AuthCrypto.PROTOCOL_VERSION;
        String serverId = identity == null ? "" : identity.serverId();
        byte[] ephemeralPublicKey = AuthCrypto.rawPublicKey(
                AuthCrypto.encodedPublicKey(handshake.keyPair()));
        byte[] serverPublicKey = identity == null ? new byte[0] : identity.publicKeyEncoded();
        byte[] signature = new byte[0];
        if (identity != null) {
            try {
                signature = identity.signChallenge(handshake.nonce(), ephemeralPublicKey);
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException("Could not sign server auth challenge", e);
            }
        }
        ServerAuth.registerHandshake(connection, handshake, protocolVersion, serverId);
        return new AuthChallengePayload(
                protocolVersion,
                serverId,
                handshake.nonce(),
                ephemeralPublicKey,
                serverPublicKey,
                signature);
    }

    @Override
    public ConfigurationTask.Type type() {
        return TYPE;
    }
}
