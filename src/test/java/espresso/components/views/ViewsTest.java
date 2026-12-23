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

package espresso.components.views;

import com.google.common.collect.ImmutableList;
import espresso.components.vpn.VpnServer;
import espresso.engine.metrics.ThroughputMeter;
import espresso.engine.net.Ipv4;
import espresso.engine.net.NetStack;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

public final class ViewsTest {

    @Test
    public void tilesShowNowAndThePeakTest() {
        final List<Tile> tiles = Views.tiles(new ThroughputMeter.Snapshot(74_300_000L, 2_100_000L,
                148_200_000L, 6_100_000L));
        assertEquals("Down now", tiles.get(0).label());
        assertEquals("74.3", tiles.get(0).value());
        assertEquals("Mbit/s", tiles.get(0).unit());
        assertEquals("2.1", tiles.get(1).value());
        assertEquals("Peak down", tiles.get(2).label());
        assertEquals("148.2", tiles.get(2).value());
        assertEquals("last 24 hours", tiles.get(2).detail());
        assertEquals("Peak up", tiles.get(3).label());
        assertEquals("6.1", tiles.get(3).value());
        assertEquals("Mbit/s", tiles.get(3).unit());
        assertEquals("last 24 hours", tiles.get(3).detail());
    }

    @Test
    public void connectionsAreBusiestFirstWithTheirNumbersTest() {
        final NetStack.Connection quiet = new NetStack.Connection("TCP", "open", 51_000, Ipv4.parse("17.253.144.10"),
                443, "gateway.icloud.com", NetStack.Connection.FROM_TLS, 900L, 4_000L, 5_800L, 32_000L, 30L, 0L,
                187_000L, 4_000L);
        final NetStack.Connection busy = new NetStack.Connection("QUIC", "open", 51_001, Ipv4.parse("142.250.72.14"),
                443, "", "", 20_000L, 3_000_000L, -1L, -1L, 0L, 0L, 5_000L, 0L);
        final NetStack.Connection lossy = new NetStack.Connection("TCP", "closing", 51_002,
                Ipv4.parse("151.101.1.140"), 443, "reddit.com", NetStack.Connection.FROM_DNS, 100L, 50_000L, 40_000L,
                90_000L, 200L, 8L, 60_000L, 1_000L);
        final OpenConnections open = ConnectionsPage.openConnections(true,
                new VpnServer.Connections(ImmutableList.of(quiet, busy, lossy), 2, ImmutableList.of()));
        assertEquals("3 open: 1 QUIC, 2 TCP; 2 DNS lookups in flight", open.summary());
        assertEquals(ImmutableList.of("quic-51001-142.250.72.14-443", "tcp-51002-151.101.1.140-443",
                "tcp-51000-17.253.144.10-443"), open.connections().stream().map(Connection::id)
                .collect(ImmutableList.toImmutableList()));
        final Connection first = open.connections().get(2);
        assertEquals("gateway.icloud.com", first.host());
        assertEquals("TLS", first.hostSource());
        assertEquals("17.253.144.10:443", first.destination());
        assertEquals("3.9 KiB", first.down());
        assertEquals("5.8 ms", first.latency());
        assertEquals("32 ms", first.server());
        assertEquals("", first.retransmitted(), "nothing resent");
        assertEquals("3m 07s", first.age());
        assertEquals(187L, first.ageSeconds());
        assertEquals("4.0%", open.connections().get(1).retransmitted());
        assertEquals("", open.connections().get(0).server(), "UDP has no connect");
        assertEquals("Not connected", ConnectionsPage.openConnections(false,
                new VpnServer.Connections(ImmutableList.of(), 0, ImmutableList.of())).summary());
    }

}
