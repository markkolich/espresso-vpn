/*
 * Copyright (c) 2026 Mark S. Kolich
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

import java.net.InetSocketAddress;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class NetStackTest {

    private final NetStack stack_ = new NetStack(null, new NetStack.Settings(Cidr.parse("10.99.0.0/24"),
            new InetSocketAddress("127.0.0.1", 53), 1360, 64, 10_000, 60_000L, 60_000L, 10_000L, 1L << 20, null),
            (clientIp, packet) -> { }, clientIp -> NetStack.Meter.NONE);

    @Test
    public void onlyConnectsBeyondLocalNetworksTimeTheInternet() {
        assertTrue(stack_.isInternet(Ipv4.parse("17.253.144.10")));
        assertTrue(stack_.isInternet(Ipv4.parse("172.32.0.1")));
        // The gateway's DNS and admin API are on this host.
        assertFalse(stack_.isInternet(Ipv4.parse("10.99.0.1")));
        assertFalse(stack_.isInternet(Ipv4.parse("192.168.1.10")));
        assertFalse(stack_.isInternet(Ipv4.parse("10.1.2.3")));
        assertFalse(stack_.isInternet(Ipv4.parse("172.16.5.5")));
        assertFalse(stack_.isInternet(Ipv4.parse("100.64.0.1")));
    }

}
