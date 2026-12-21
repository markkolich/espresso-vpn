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
import espresso.engine.metrics.Activity;
import espresso.engine.net.Ipv4;
import espresso.engine.net.NetStack;

import java.time.Duration;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;

/**
 * A device's open connections for {@link Views} and the API: each connection and refused packet
 * formatted for display, busiest first.
 */
/* package */ final class ConnectionsPage {

    private static final long MILLIS_PER_SECOND = 1_000L;

    private ConnectionsPage() {
    }

    /**
     * A device's open connections, busiest first, and the packets it sent that weren't
     * relayed. {@code connected}: whether the device is connected now.
     */
    /* package */ static OpenConnections openConnections(
            final boolean connected,
            final VpnServer.Connections open) {
        final Comparator<NetStack.Connection> busiest = Comparator.comparingLong(
                (NetStack.Connection c) -> c.bytesToClient() + c.bytesFromClient());
        final List<Connection> connections = open.connections().stream()
                .sorted(busiest.reversed())
                .map(ConnectionsPage::toConnection)
                .collect(ImmutableList.toImmutableList());
        final List<Refused> refused = open.refused().stream()
                .map(ConnectionsPage::toRefused)
                .collect(ImmutableList.toImmutableList());
        if (!connected && connections.isEmpty()) {
            return new OpenConnections(false, "Not connected", connections, refused);
        }

        final Map<String, Long> byProtocol = connections.stream()
                .collect(Collectors.groupingBy(Connection::protocol, TreeMap::new, Collectors.counting()));
        final String kinds = byProtocol.entrySet().stream()
                .map(e -> e.getValue() + " " + e.getKey())
                .collect(Collectors.joining(", "));
        final String lookups = lookupsInFlight(open.dnsLookups());

        return new OpenConnections(connected, connections.size() + " open"
                + (kinds.isEmpty() ? "" : ": " + kinds) + lookups, connections, refused);
    }

    /**
     * The connection, formatted for display.
     */
    /* package */ static Connection toConnection(
            final NetStack.Connection c) {
        final String destination = Ipv4.format(c.remoteIp()) + ":" + c.remotePort();
        final String source = switch (c.hostSource()) {
            case NetStack.Connection.FROM_TLS -> "TLS";
            case NetStack.Connection.FROM_DNS -> "DNS";
            default -> "";
        };
        final String retransmitted = c.retransmitted() > 0
                ? Charts.retransmitted(c.segments(), c.retransmitted()) : "";
        final String protocol = c.protocol().toLowerCase(Locale.ROOT);

        return new Connection(
                protocol + "-" + c.clientPort() + "-" + destination.replace(':', '-'),
                c.protocol(),
                protocol,
                c.host(),
                source,
                destination,
                c.state(),
                Formats.bytes(c.bytesToClient()),
                Formats.bytes(c.bytesFromClient()),
                c.bytesToClient(),
                c.bytesFromClient(),
                c.lowestRttMicros() >= 0L ? Formats.milliseconds(c.lowestRttMicros()) : "",
                c.connectMicros() >= 0L ? Formats.milliseconds(c.connectMicros()) : "",
                c.connectMicros(),
                retransmitted,
                Formats.duration(Duration.ofMillis(c.ageMillis())),
                c.ageMillis() / MILLIS_PER_SECOND,
                Formats.duration(Duration.ofMillis(c.idleMillis())));
    }

    /**
     * The refused packets of one kind, formatted for display.
     */
    /* package */ static Refused toRefused(
            final Activity.Refused refused) {
        final NetStack.Refusal r = refused.refusal();
        return new Refused(
                Formats.eventTime(refused.last()),
                r.protocol(),
                Ipv4.format(r.destination()) + (r.port() >= 0 ? ":" + r.port() : ""),
                r.host() != null ? r.host() : "",
                r.reason(),
                refused.count());
    }

    /**
     * The open connections' note on DNS lookups still in flight: empty when there are none.
     */
    private static String lookupsInFlight(
            final int dnsLookups) {
        if (dnsLookups > 0) {
            return "; " + dnsLookups + " DNS lookup" + (dnsLookups == 1 ? "" : "s") + " in flight";
        }

        return "";
    }

}
