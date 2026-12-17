package ru.undermine.authmod.client;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.List;

import net.minecraft.client.gui.Font;
import net.minecraft.client.gui.GuiGraphics;
import net.minecraft.client.gui.components.CommandSuggestions;
import net.minecraft.client.gui.screens.ChatScreen;
import net.minecraft.network.chat.Component;
import net.minecraft.util.FormattedCharSequence;
import net.minecraft.util.Mth;

import ru.undermine.authmod.chat.ChatChannel;

/**
 * A chat screen with per-channel history and an "All" filter. The actual message
 * history is captured in {@link ChatChannelClient} from ClientChatReceivedEvent.
 */
public class ChannelChatScreen extends ChatScreen {
    private static final int TAB_START_X = 4;
    private static final int TAB_HEIGHT = 11;
    private static final int TAB_GAP = 2;
    private static final int TAB_PADDING_X = 4;
    private static final int TAB_TOP_OFFSET = 30;
    private static final Field COMMAND_SUGGESTIONS = chatField("commandSuggestions");

    private int scroll;

    public ChannelChatScreen(String initial) {
        super(initial);
    }

    @Override
    public void render(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        renderHistory(graphics);
        renderTabs(graphics, mouseX, mouseY);
        graphics.fill(2, this.height - 14, this.width - 2, this.height - 2,
                this.minecraft.options.getBackgroundColor(Integer.MIN_VALUE));
        this.input.render(graphics, mouseX, mouseY, partialTick);
        CommandSuggestions suggestions = suggestions();
        if (suggestions != null) {
            graphics.pose().pushPose();
            graphics.pose().translate(0.0F, 0.0F, 200.0F);
            suggestions.render(graphics, mouseX, mouseY);
            graphics.pose().popPose();
        }
    }

    private void renderHistory(GuiGraphics graphics) {
        List<Component> messages = ChatChannelClient.messages();
        int width = Math.min(320, Math.max(16, this.width - 8));
        List<FormattedCharSequence> lines = new ArrayList<>();
        for (Component message : messages) {
            lines.addAll(this.font.split(message, width));
        }

        int bottom = tabY() - 6;
        int lineHeight = this.font.lineHeight;
        int maxVisible = Math.max(1, (bottom - 4) / lineHeight);
        int maxScroll = Math.max(0, lines.size() - maxVisible);
        scroll = Mth.clamp(scroll, 0, maxScroll);
        int end = lines.size() - scroll;
        int start = Math.max(0, end - maxVisible);
        for (int i = start; i < end; i++) {
            int y = bottom - (end - i) * lineHeight;
            graphics.drawString(this.font, lines.get(i), 4, y, 0xFFFFFFFF, true);
        }
    }

    private void renderTabs(GuiGraphics graphics, int mouseX, int mouseY) {
        int y = tabY();
        int x = TAB_START_X;
        int end = TAB_START_X;
        for (int index = 0; index <= ChatChannel.values().length; index++) {
            end += tabWidth(index) + TAB_GAP;
        }
        graphics.fill(2, y - 1, end + 1, y + TAB_HEIGHT + 1, 0x88000000);

        for (int index = 0; index <= ChatChannel.values().length; index++) {
            int width = tabWidth(index);
            boolean active = isActive(index);
            boolean hovered = mouseX >= x && mouseX < x + width
                    && mouseY >= y && mouseY < y + TAB_HEIGHT;
            graphics.fill(x, y, x + width, y + TAB_HEIGHT,
                    active ? 0xCC2A2A2A : hovered ? 0x882A2A2A : 0x44111111);
            graphics.drawString(this.font, tabLabel(index), x + TAB_PADDING_X, y + 2,
                    hovered ? 0xFFFFFFFF : active ? tabColor(index) : 0xFFAAAAAA, true);
            x += width + TAB_GAP;
        }

        Component sending = Component.translatable("authmod.chat.sending",
                Component.translatable(ChatChannelClient.selected().translationKey()));
        int sendX = this.width - 4 - this.font.width(sending);
        if (sendX > end + 8) {
            graphics.drawString(this.font, sending, sendX, y + 2, 0xFFAAAAAA, true);
        }
    }

    @Override
    public boolean mouseClicked(double mouseX, double mouseY, int button) {
        if (button == 0) {
            int index = tabIndexAt(mouseX, mouseY);
            if (index == 0) {
                ChatChannelClient.showAll(true);
                scroll = 0;
                return true;
            }
            if (index > 0) {
                ChatChannelClient.select(ChatChannel.values()[index - 1]);
                scroll = 0;
                return true;
            }
        }
        return super.mouseClicked(mouseX, mouseY, button);
    }

    @Override
    public boolean mouseScrolled(double mouseX, double mouseY, double scrollX, double scrollY) {
        CommandSuggestions suggestions = suggestions();
        if (suggestions != null && suggestions.mouseScrolled(scrollY)) {
            return true;
        }
        scroll = Math.max(0, scroll - (int) Math.round(scrollY * 3.0D));
        return true;
    }

    private boolean isActive(int index) {
        if (ChatChannelClient.showAll()) {
            return index == 0;
        }
        return index > 0 && ChatChannel.values()[index - 1] == ChatChannelClient.selected();
    }

    private Component tabLabel(int index) {
        return index == 0
                ? Component.translatable("authmod.chat.tab.all")
                : Component.translatable(ChatChannel.values()[index - 1].translationKey());
    }

    private int tabWidth(int index) {
        return this.font.width(tabLabel(index)) + TAB_PADDING_X * 2;
    }

    private int tabColor(int index) {
        return index == 0 ? 0xFFFFFFFF : ChatChannel.values()[index - 1].color();
    }

    private int tabIndexAt(double mouseX, double mouseY) {
        int y = tabY();
        if (mouseY < y || mouseY >= y + TAB_HEIGHT) {
            return -1;
        }
        int x = TAB_START_X;
        for (int index = 0; index <= ChatChannel.values().length; index++) {
            int width = tabWidth(index);
            if (mouseX >= x && mouseX < x + width) {
                return index;
            }
            x += width + TAB_GAP;
        }
        return -1;
    }

    private int tabY() {
        return this.height - TAB_TOP_OFFSET;
    }

    private CommandSuggestions suggestions() {
        if (COMMAND_SUGGESTIONS == null) {
            return null;
        }
        try {
            return (CommandSuggestions) COMMAND_SUGGESTIONS.get(this);
        } catch (IllegalAccessException ignored) {
            return null;
        }
    }

    private static Field chatField(String name) {
        try {
            Field field = ChatScreen.class.getDeclaredField(name);
            field.setAccessible(true);
            return field;
        } catch (NoSuchFieldException ignored) {
            return null;
        }
    }
}
