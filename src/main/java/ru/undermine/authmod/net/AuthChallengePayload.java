package ru.undermine.authmod.net;

import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.codec.ByteBufCodecs;
import net.minecraft.network.codec.StreamCodec;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.resources.ResourceLocation;

import ru.undermine.authmod.AuthMod;

/**
 * Server -&gt; client: handshake challenge.
 *
 * <p>Version 3 carries the registered server id, its Ed25519 public key and a signature
 * over the challenge so the client can obtain a server-scoped proof from the API.
 * Version 2 is the legacy bearer-token handshake without a signed server identity.
 */
public record AuthChallengePayload(int version, String serverId, byte[] nonce, byte[] ephemeralPublicKey,
                                   byte[] serverPublicKey, byte[] challengeSignature) implements CustomPacketPayload {
    public static final Type<AuthChallengePayload> TYPE =
            new Type<>(ResourceLocation.fromNamespaceAndPath(AuthMod.MODID, "auth_challenge"));

    public static final StreamCodec<FriendlyByteBuf, AuthChallengePayload> STREAM_CODEC = StreamCodec.composite(
            ByteBufCodecs.VAR_INT, AuthChallengePayload::version,
            ByteBufCodecs.stringUtf8(128), AuthChallengePayload::serverId,
            ByteBufCodecs.byteArray(AuthCrypto.MAX_NONCE), AuthChallengePayload::nonce,
            ByteBufCodecs.byteArray(AuthCrypto.MAX_PUBLIC_KEY), AuthChallengePayload::ephemeralPublicKey,
            ByteBufCodecs.byteArray(AuthCrypto.MAX_PUBLIC_KEY), AuthChallengePayload::serverPublicKey,
            ByteBufCodecs.byteArray(AuthCrypto.MAX_SIGNATURE), AuthChallengePayload::challengeSignature,
            AuthChallengePayload::new);

    @Override
    public Type<AuthChallengePayload> type() {
        return TYPE;
    }
}
