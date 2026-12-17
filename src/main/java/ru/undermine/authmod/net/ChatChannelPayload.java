package ru.undermine.authmod.net;

import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.codec.StreamCodec;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.resources.ResourceLocation;

import ru.undermine.authmod.AuthMod;

/** Client -&gt; server: one message for a non-global chat channel. */
public record ChatChannelPayload(String channel, String message) implements CustomPacketPayload {
    public static final Type<ChatChannelPayload> TYPE =
            new Type<>(ResourceLocation.fromNamespaceAndPath(AuthMod.MODID, "chat_channel"));

    public static final StreamCodec<FriendlyByteBuf, ChatChannelPayload> STREAM_CODEC = StreamCodec.of(
            (buffer, payload) -> {
                buffer.writeUtf(payload.channel(), 16);
                buffer.writeUtf(payload.message(), 512);
            },
            buffer -> new ChatChannelPayload(buffer.readUtf(16), buffer.readUtf(512)));

    @Override
    public Type<ChatChannelPayload> type() {
        return TYPE;
    }
}
