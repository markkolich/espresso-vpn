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

package espresso.components.network;

import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableSet;
import com.typesafe.config.ConfigFactory;
import espresso.engine.net.Cidr;
import espresso.engine.net.NetStack;
import espresso.exceptions.EspressoException;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class EspressoNetworkConfigTest {

    @Test
    public void parsesRoutesTest() {
        assertEquals(ImmutableList.of(Cidr.parse("192.168.1.0/24"), Cidr.parse("0.0.0.0/0")),
                EspressoNetworkConfig.parseRoutes(ImmutableList.of("192.168.1.0/24", " 0.0.0.0/0 ")));
    }

    @Test
    public void rejectsBadRoutesTest() {
        assertThrows(EspressoException.class, () -> EspressoNetworkConfig.parseRoutes(ImmutableList.of()));
        assertThrows(EspressoException.class,
                () -> EspressoNetworkConfig.parseRoutes(ImmutableList.of("192.168.1.0")));
        assertThrows(EspressoException.class,
                () -> EspressoNetworkConfig.parseRoutes(ImmutableList.of("192.168.1.0/33")));
        assertThrows(EspressoException.class,
                () -> EspressoNetworkConfig.parseRoutes(Collections.nCopies(33, "10.0.0.0/8")));
    }

    @Test
    public void parsesTheTransportTest() {
        assertTrue(EspressoNetworkConfig.parseTransport("auto"));
        assertTrue(EspressoNetworkConfig.parseTransport(" AUTO "));
        assertFalse(EspressoNetworkConfig.parseTransport("nio"));
        assertThrows(EspressoException.class, () -> EspressoNetworkConfig.parseTransport("epoll"));
    }

    @Test
    public void refusesBufferBudgetsUnder64kTest() {
        EspressoNetworkConfig.checkBufferedBytes(64L * 1024L, 64L * 1024L);
        EspressoNetworkConfig.checkBufferedBytes(32L << 20, 16L << 20);
        assertThrows(EspressoException.class, () -> EspressoNetworkConfig.checkBufferedBytes(64L * 1024L - 1L,
                16L << 20));
        assertThrows(EspressoException.class, () -> EspressoNetworkConfig.checkBufferedBytes(32L << 20,
                64L * 1024L - 1L));
    }

    @Test
    public void refusesSharesThatMakeNoSenseTest() {
        EspressoNetworkConfig.checkTcpFlowsShare(0.01);
        EspressoNetworkConfig.checkTcpFlowsShare(0.75);
        EspressoNetworkConfig.checkTcpFlowsShare(1.0);
        for (final double bad : new double[] {0.0, -0.5, 1.01, 75.0, Double.NaN}) {
            assertThrows(EspressoException.class, () -> EspressoNetworkConfig.checkTcpFlowsShare(bad));
        }
    }

    @Test
    public void parsesForwardsToLoopbackAndPrivateNetworksTest() {
        final List<NetStack.Forward> forwards = forwards("[{ port = 8084, to = \"127.0.0.1:8084\", name = \"Wiki\","
                + " path = \"/wiki/\" }, { port = 8443, to = \" 192.168.0.1:443 \", clients = [\"foobar\"] },"
                + " { port = 8085, to = \"192.168.100.1:443\", path = \"/\", https = true }]");
        assertEquals(3, forwards.size());
        assertEquals(new NetStack.Forward(8084, new InetSocketAddress("127.0.0.1", 8084), ImmutableSet.of(), "Wiki",
                "/wiki/", false), forwards.get(0));
        assertEquals(new NetStack.Forward(8443, new InetSocketAddress("192.168.0.1", 443), ImmutableSet.of("foobar"),
                null, null, false), forwards.get(1));
        assertEquals(new NetStack.Forward(8085, new InetSocketAddress("192.168.100.1", 443), ImmutableSet.of(), null,
                "/", true), forwards.get(2));
        assertEquals(ImmutableList.of(), forwards("[]"));
    }

    @Test
    public void refusesForwardsAnywhereButLoopbackOrPrivateNetworksTest() {
        for (final String bad : ImmutableList.of(
                "[{ port = 8084, to = \"8.8.8.8:53\" }]",
                "[{ port = 8084, to = \"169.254.169.254:80\" }]",
                "[{ port = 8084, to = \"10.77.0.5:80\" }]",
                "[{ port = 8084, to = \"224.0.0.1:80\" }]",
                "[{ port = 53, to = \"127.0.0.1:5353\" }]",
                "[{ port = 80, to = \"127.0.0.1:8080\" }]",
                "[{ port = 0, to = \"127.0.0.1:8080\" }]",
                "[{ port = 70000, to = \"127.0.0.1:8080\" }]",
                "[{ port = 8084, to = \"127.0.0.1:8084\" }, { port = 8084, to = \"127.0.0.1:8085\" }]",
                "[{ port = 8084, to = \"127.0.0.1\" }]",
                "[{ port = 8084, to = \"foobar.local:8084\" }]",
                "[{ port = 8084, to = \"127.0.0.1:8084\", path = \"foobar/\" }]",
                "[{ port = 8084 }]")) {
            assertThrows(EspressoException.class, () -> forwards(bad), bad);
        }
    }

    private static List<NetStack.Forward> forwards(
            final String hocon) {
        return EspressoNetworkConfig.parseForwards(ConfigFactory.parseString("forwards = " + hocon)
                .getConfigList("forwards"), Cidr.parse("10.77.0.0/24"));
    }

}
