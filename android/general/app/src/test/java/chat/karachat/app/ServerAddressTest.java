package chat.karachat.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import org.junit.Test;

public class ServerAddressTest {
    @Test
    public void takesDomainsAndLinks() {
        for (String s : new String[] {"chat.example.org", " Chat.Example.org ", "https://chat.example.org/", "HTTPS://chat.example.org/#/invite/abc", "chat.example.org?x=1"})
            assertEquals(s, "chat.example.org", ServerAddress.domain(s));
        assertEquals("xn--bcher-kva.example", ServerAddress.domain("bücher.example"));
    }

    @Test
    public void refusesEverythingElse() {
        for (String s : new String[] {null, "", "localhost", "192.168.1.5", "[::1]", "http://chat.example.org", "javascript:alert(1)", "chat.example.org:8443", "me@chat.example.org", "https://good.example@evil.example/", "chat..example.org", "-a.example", "a b.example", "chat.example.org\\@evil.example"})
            assertNull(s, ServerAddress.domain(s));
    }
}
