/*
 * Copyright (c) 2027 Mark S. Kolich
 * https://mark.koli.ch
 *
 * Permission is hereby granted, free of charge, to any person
 * obtaining a copy of this software and associated documentation
 * files (the "Software"), to deal in the Software without
 * restriction, including without limitation the rights to use,
 * copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the
 * Software is furnished to do so, subject to the following
 * conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES
 * OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT
 * HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
 * WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
 * OTHER DEALINGS IN THE SOFTWARE.
 */

package espresso.engine.net;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

public final class HostnamesTest {

    private static final int CLIENT = Ipv4.parse("10.77.0.2");
    private static final int OTHER_CLIENT = Ipv4.parse("10.77.0.3");

    @Test
    public void remembersNamesPerClientUntilItIsGoneTest() {
        final Hostnames hostnames = new Hostnames();
        final int address = Ipv4.parse("17.253.144.10");
        hostnames.learn(CLIENT, TestMessages.dnsResponse("gateway.icloud.com", address));
        assertEquals("gateway.icloud.com", hostnames.lookup(CLIENT, address));
        assertNull(hostnames.lookup(OTHER_CLIENT, address), "one client's lookups aren't another's");
        hostnames.forget(CLIENT);
        assertNull(hostnames.lookup(CLIENT, address));
    }

    @Test
    public void forgetsTheLeastRecentlyUsedFirstTest() {
        final Hostnames hostnames = new Hostnames();
        final int first = Ipv4.parse("198.51.100.1");
        hostnames.learn(CLIENT, TestMessages.dnsResponse("first.example.com", first));
        for (int i = 0; i < 2_000; i++) {
            hostnames.learn(CLIENT, TestMessages.dnsResponse("host" + i + ".example.com", 0x0A000000 + i));
            if (i % 100 == 0) {
                // Kept in use, so it stays.
                hostnames.lookup(CLIENT, first);
            }
        }

        assertEquals("first.example.com", hostnames.lookup(CLIENT, first));
        assertNull(hostnames.lookup(CLIENT, 0x0A000000), "the oldest unused one went");
        assertEquals("host1999.example.com", hostnames.lookup(CLIENT, 0x0A000000 + 1_999));
    }

}
