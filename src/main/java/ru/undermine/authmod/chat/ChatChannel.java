package ru.undermine.authmod.chat;

/** The four in-game chat channels. Shared by the client GUI and the server broadcaster. */
public enum ChatChannel {
    GLOBAL("global", "G", 0xFFF4C542, "authmod.chat.tab.global"),
    LOCAL("local", "L", 0xFF55FF55, "authmod.chat.tab.local"),
    COUNTRY("country", "C", 0xFF5599FF, "authmod.chat.tab.country"),
    ADMIN("admin", "A", 0xFFFF5555, "authmod.chat.tab.admin");

    private final String id;
    private final String prefix;
    private final int color;
    private final String translationKey;

    ChatChannel(String id, String prefix, int color, String translationKey) {
        this.id = id;
        this.prefix = prefix;
        this.color = color;
        this.translationKey = translationKey;
    }

    public String id() {
        return id;
    }

    public String prefix() {
        return prefix;
    }

    public int color() {
        return color;
    }

    public String translationKey() {
        return translationKey;
    }

    public static ChatChannel byId(String id) {
        if (id != null) {
            for (ChatChannel channel : values()) {
                if (channel.id.equalsIgnoreCase(id)) {
                    return channel;
                }
            }
        }
        return null;
    }

    /** Reads the [G]/[L]/[C]/[A] marker from a received chat line. */
    public static ChatChannel byPrefix(String text) {
        if (text != null) {
            for (ChatChannel channel : values()) {
                if (text.startsWith("[" + channel.prefix + "] ")) {
                    return channel;
                }
            }
        }
        return null;
    }
}
