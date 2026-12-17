package ru.undermine.authmod.net;

import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.codec.ByteBufCodecs;
import net.minecraft.network.codec.StreamCodec;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.resources.ResourceLocation;

import ru.undermine.authmod.AuthMod;

/**
 * Client -&gt; server: encrypted credential (v3: server-scoped proof; v2 legacy: bearer token)
 * using the server's ephemeral key (ECDH X25519 + HKDF-SHA256 + AES-256-GCM).
 * An empty credential means authentication was unavailable.
 */
public record AuthTokenPayload(int version, byte[] clientPublicKey, byte[] iv, byte[] ciphertext,
                               boolean knownAccount) implements CustomPacketPayload {
    public static final Type<AuthTokenPayload> TYPE =
            new Type<>(ResourceLocation.fromNamespaceAndPath(AuthMod.MODID, "auth_token"));

    public static final StreamCodec<FriendlyByteBuf, AuthTokenPayload> STREAM_CODEC = StreamCodec.composite(
            ByteBufCodecs.VAR_INT, AuthTokenPayload::version,
            ByteBufCodecs.byteArray(AuthCrypto.MAX_PUBLIC_KEY), AuthTokenPayload::clientPublicKey,
            ByteBufCodecs.byteArray(AuthCrypto.IV_LENGTH), AuthTokenPayload::iv,
            ByteBufCodecs.byteArray(AuthCrypto.MAX_CIPHERTEXT), AuthTokenPayload::ciphertext,
            ByteBufCodecs.BOOL, AuthTokenPayload::knownAccount,
            AuthTokenPayload::new);

    @Override
    public Type<AuthTokenPayload> type() {
        return TYPE;
    }
}
