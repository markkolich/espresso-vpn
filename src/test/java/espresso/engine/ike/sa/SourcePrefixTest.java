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

package espresso.engine.ike.sa;

import org.junit.jupiter.api.Test;

import java.net.InetAddress;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

public final class SourcePrefixTest {

    @Test
    public void ipv4AddressesShareTheirSlash24Test() throws Exception {
        assertEquals(InetAddress.getByName("198.51.100.0"), SourcePrefix.of(InetAddress.getByName("198.51.100.7")));
        assertEquals(SourcePrefix.of(InetAddress.getByName("198.51.100.1")),
                SourcePrefix.of(InetAddress.getByName("198.51.100.254")));
        assertNotEquals(SourcePrefix.of(InetAddress.getByName("198.51.100.1")),
                SourcePrefix.of(InetAddress.getByName("198.51.101.1")));
    }

    @Test
    public void ipv6AddressesShareTheirSlash64Test() throws Exception {
        assertEquals(InetAddress.getByName("2001:db8:1:2::"),
                SourcePrefix.of(InetAddress.getByName("2001:db8:1:2:aaaa:bbbb:cccc:dddd")));
        assertEquals(SourcePrefix.of(InetAddress.getByName("2001:db8:1:2::1")),
                SourcePrefix.of(InetAddress.getByName("2001:db8:1:2:ffff:ffff:ffff:ffff")));
        assertNotEquals(SourcePrefix.of(InetAddress.getByName("2001:db8:1:2::1")),
                SourcePrefix.of(InetAddress.getByName("2001:db8:1:3::1")));
    }

    @Test
    public void ipv6SitesAreTheirSlash48Test() throws Exception {
        assertEquals(InetAddress.getByName("2001:db8:1::"),
                SourcePrefix.siteOf(InetAddress.getByName("2001:db8:1:2:aaaa:bbbb:cccc:dddd")));
        assertEquals(SourcePrefix.siteOf(InetAddress.getByName("2001:db8:1:0::1")),
                SourcePrefix.siteOf(InetAddress.getByName("2001:db8:1:ffff::1")));
        assertNotEquals(SourcePrefix.siteOf(InetAddress.getByName("2001:db8:1::1")),
                SourcePrefix.siteOf(InetAddress.getByName("2001:db8:2::1")));
    }

    @Test
    public void ipv4SitesAreTheirSlash24Test() throws Exception {
        assertEquals(SourcePrefix.of(InetAddress.getByName("198.51.100.7")),
                SourcePrefix.siteOf(InetAddress.getByName("198.51.100.7")));
    }

    @Test
    public void anIpv4MappedAddressIsItsIpv4NetworkTest() throws Exception {
        // Java hands an IPv4 datagram on a dual-stack socket over as an Inet4Address.
        assertEquals(SourcePrefix.of(InetAddress.getByName("192.0.2.9")),
                SourcePrefix.of(InetAddress.getByName("::ffff:192.0.2.200")));
    }

}
