package ru.undermine.authmod.net;

import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.codec.ByteBufCodecs;
import net.minecraft.network.codec.StreamCodec;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.resources.ResourceLocation;

import ru.undermine.authmod.AuthMod;

/** Client -&gt; server (play): request a fresh challenge to send a proof after /log or /reg. */
public record AuthSessionChallengeRequestPayload(int version) implements CustomPacketPayload {
    public static final Type<AuthSessionChallengeRequestPayload> TYPE =
            new Type<>(ResourceLocation.fromNamespaceAndPath(AuthMod.MODID, "auth_session_challenge_request"));

    public static final StreamCodec<FriendlyByteBuf, AuthSessionChallengeRequestPayload> STREAM_CODEC =
            StreamCodec.of(
                    (buffer, payload) -> buffer.writeVarInt(payload.version()),
                    buffer -> new AuthSessionChallengeRequestPayload(buffer.readVarInt()));

    @Override
    public Type<AuthSessionChallengeRequestPayload> type() {
        return TYPE;
    }
}
