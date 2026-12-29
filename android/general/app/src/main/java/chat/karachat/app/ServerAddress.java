package chat.karachat.app;

import java.net.IDN;
import java.util.Locale;
import java.util.regex.Pattern;

/** Turns what someone types or pastes into a server's domain. */
final class ServerAddress {
    // The same rule as Domain in hosting/home/config.ts: a real domain, never an IP address.
    private static final Pattern DOMAIN = Pattern.compile("(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]");

    private ServerAddress() {}

    /** The domain in lower case, or null. Takes "chat.example.org" and any https link to the server. */
    static String domain(String typed) {
        if (typed == null) return null;
        String s = typed.trim();
        if (s.regionMatches(true, 0, "https://", 0, 8)) s = s.substring(8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '/' || c == '?' || c == '#') {
                s = s.substring(0, i);
                break;
            }
        }
        try {
            s = IDN.toASCII(s).toLowerCase(Locale.ROOT);
        } catch (IllegalArgumentException e) {
            return null;
        }
        return DOMAIN.matcher(s).matches() ? s : null;
    }
}
