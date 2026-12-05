package ru.undermine.authmod.client;

import com.mojang.brigadier.CommandDispatcher;

import net.minecraft.commands.CommandSourceStack;
import net.minecraft.commands.Commands;

import ru.undermine.authmod.chat.ChatChannel;

/** Client-side /chat &lt;global|local|country|admin&gt; switch. */
public final class ChatChannelCommands {
    private ChatChannelCommands() {
    }

    public static void register(CommandDispatcher<CommandSourceStack> dispatcher) {
        dispatcher.register(Commands.literal("chat")
                .executes(context -> {
                    ChatChannelClient.select(ChatChannelClient.selected());
                    return 1;
                })
                .then(Commands.literal("all").executes(context -> {
                    ChatChannelClient.showAll(true);
                    return 1;
                }))
                .then(Commands.literal("global").executes(context -> select(ChatChannel.GLOBAL)))
                .then(Commands.literal("local").executes(context -> select(ChatChannel.LOCAL)))
                .then(Commands.literal("country").executes(context -> select(ChatChannel.COUNTRY)))
                .then(Commands.literal("admin").executes(context -> select(ChatChannel.ADMIN))));
    }

    private static int select(ChatChannel channel) {
        ChatChannelClient.select(channel);
        return 1;
    }
}
