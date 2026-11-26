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

package espresso.controllers;

import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableSet;
import com.google.common.net.InetAddresses;
import com.kolich.buildversion.BuildVersion;
import curacao.annotations.Controller;
import curacao.annotations.Injectable;
import curacao.annotations.Route;
import curacao.freemarker.entities.FreeMarkerContent;
import espresso.components.clients.ClientsConfig;
import espresso.components.freemarker.EspressoFreeMarkerContent;
import espresso.components.ike.IkeConfig;
import espresso.components.network.NetworkConfig;
import espresso.components.profile.ProfileConfig;
import espresso.components.vpn.VpnServer;
import espresso.net.Ipv4;

import java.lang.management.ManagementFactory;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import static curacao.annotations.Route.Method.GET;

/**
 * The status page at the web root: a quick, self-contained look at the server, its connected
 * clients and their tunnels, and the counters. Like the rest of the admin API it listens on
 * localhost only, so it can link to each client's profile.
 */
@Controller
public final class Index {

    private static final String TEMPLATE = "templates/index.ftl";

    private static final DateTimeFormatter TIMESTAMP = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss z",
            Locale.US).withZone(ZoneId.systemDefault());

    private static final long KIB = 1024L;
    private static final String[] UNITS = {"B", "KiB", "MiB", "GiB", "TiB"};

    private final VpnServer vpnServer_;
    private final IkeConfig ikeConfig_;
    private final NetworkConfig networkConfig_;
    private final ProfileConfig profileConfig_;
    private final ClientsConfig clientsConfig_;

    @Injectable
    public Index(
            final VpnServer vpnServer,
            final IkeConfig ikeConfig,
            final NetworkConfig networkConfig,
            final ProfileConfig profileConfig,
            final ClientsConfig clientsConfig) {
        vpnServer_ = vpnServer;
        ikeConfig_ = ikeConfig;
        networkConfig_ = networkConfig;
        profileConfig_ = profileConfig;
        clientsConfig_ = clientsConfig;
    }

    /**
     * A label and its value, for the two summary tables.
     *
     * @param label the label
     * @param value the value
     */
    public record Row(
            String label,
            String value) {

    }

    /**
     * One IKE SA, formatted for display.
     *
     * @param identity the client identity, or "-" before authentication
     * @param virtualIp the client's tunnel address
     * @param peer where the client is now
     * @param state the SA state
     * @param suite the IKE algorithms
     * @param mobike "yes" or "no"
     * @param age how long ago the SA was created
     * @param idle how long since the client was heard from
     * @param tunnels the Child SAs
     */
    public record Sa(
            String identity,
            String virtualIp,
            String peer,
            String state,
            String suite,
            String mobike,
            String age,
            String idle,
            List<Tunnel> tunnels) {

    }

    /**
     * One Child SA, formatted for display.
     *
     * @param spis our SPI and the client's
     * @param suite the ESP algorithms
     * @param retired whether a rekey has replaced it
     * @param in traffic from the client
     * @param out traffic to the client
     */
    public record Tunnel(
            String spis,
            String suite,
            boolean retired,
            String in,
            String out) {

    }

    /**
     * A configured client.
     *
     * @param id the client's identity
     * @param connected whether it has an established SA right now
     */
    public record Client(
            String id,
            boolean connected) {

    }

    @Route(value = "^/$",
            methods = GET)
    public FreeMarkerContent index() throws Exception {
        final VpnServer.Stats stats = vpnServer_.getStats();
        final List<VpnServer.SaView> sas = vpnServer_.listSas();
        final Set<String> connected = sas.stream()
                .filter(sa -> "ESTABLISHED".equals(sa.state()) && sa.identity() != null)
                .map(VpnServer.SaView::identity)
                .collect(ImmutableSet.toImmutableSet());

        return EspressoFreeMarkerContent.newHtmlBuilder(TEMPLATE)
                .withAttr("server", server())
                .withAttr("counters", counters(stats))
                .withAttr("sas", sas.stream().map(Index::toSa).collect(ImmutableList.toImmutableList()))
                .withAttr("clients", clientsConfig_.getClients().stream()
                        .map(c -> new Client(c.id(), connected.contains(c.id())))
                        .collect(ImmutableList.toImmutableList()))
                .withAttr("connected", stats.connected())
                .withAttr("halfOpen", stats.halfOpen())
                .withAttr("now", TIMESTAMP.format(Instant.now()))
                .build();
    }

    private List<Row> server() {
        final BuildVersion build = BuildVersion.getInstance();
        final int gateway = networkConfig_.getPool().network() + 1;
        return ImmutableList.of(
                new Row("Version", build.getVersion() + " (" + build.getBuildNumber() + ", built "
                        + build.getTimestamp() + ")"),
                new Row("JVM", System.getProperty("java.runtime.version", System.getProperty("java.version"))
                        + ", " + Runtime.getRuntime().availableProcessors() + " CPUs, "
                        + bytes(Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory()) + " of "
                        + bytes(Runtime.getRuntime().maxMemory()) + " heap"),
                new Row("Uptime", duration(Duration.ofMillis(ManagementFactory.getRuntimeMXBean().getUptime()))),
                new Row("Server identity", ikeConfig_.getServerId()),
                new Row("Profiles connect to", profileConfig_.getRemoteAddress()),
                new Row("IKE", address(vpnServer_.getListenAddress())),
                new Row("NAT-T and ESP", address(vpnServer_.getNatTraversalListenAddress())),
                new Row("Address pool", networkConfig_.getPool() + " (gateway " + Ipv4.format(gateway) + ")"),
                new Row("DNS forwarded to", address(networkConfig_.getDnsUpstream())),
                new Row("MOBIKE", ikeConfig_.isMobike() ? "enabled" : "disabled"));
    }

    private static List<Row> counters(
            final VpnServer.Stats s) {
        return ImmutableList.of(
                new Row("Connected clients", String.valueOf(s.connected())),
                new Row("Half-open IKE SAs", String.valueOf(s.halfOpen())),
                new Row("Virtual IPs in use", String.valueOf(s.addressesInUse())),
                new Row("COOKIE challenges sent", String.valueOf(s.cookiesSent())),
                new Row("TCP data buffered", bytes(s.bufferedBytes())),
                new Row("IKE SAs established", String.valueOf(s.ikeSasEstablished())),
                new Row("Authentication failures", String.valueOf(s.ikeAuthFailures())),
                new Row("Rekeys", String.valueOf(s.rekeys())),
                new Row("IKE messages (dropped)", s.ikeMessages() + " (" + s.ikeDropped() + ")"),
                new Row("ESP packets", String.valueOf(s.espPackets())),
                new Row("ESP failures: auth / replay / unknown SPI",
                        s.espAuthFailures() + " / " + s.espReplays() + " / " + s.espDropped()),
                new Row("TCP flows: open / total", s.tcpFlows() + " / " + s.tcpFlowsOpened()),
                new Row("UDP flows: open / total", s.udpFlows() + " / " + s.udpFlowsOpened()),
                new Row("Refused by the network stack", String.valueOf(s.netRefused())),
                new Row("Datagrams / NAT keepalives / malformed",
                        s.datagrams() + " / " + s.natKeepalives() + " / " + s.malformed()),
                new Row("Packets not sent", String.valueOf(s.sendDropped())));
    }

    private static Sa toSa(
            final VpnServer.SaView sa) {
        final Instant now = Instant.now();
        return new Sa(
                sa.identity() != null ? sa.identity() : "-",
                sa.virtualIp() != null ? sa.virtualIp() : "-",
                sa.peer().startsWith("/") ? sa.peer().substring(1) : sa.peer(),
                sa.state(),
                sa.suite(),
                sa.mobike() ? "yes" : "no",
                duration(Duration.between(sa.created(), now)),
                duration(Duration.ofSeconds(sa.idleSeconds())),
                sa.children().stream()
                        .map(c -> new Tunnel(
                                c.inboundSpi() + " / " + c.outboundSpi(),
                                c.suite(),
                                c.retired(),
                                c.packetsIn() + " pkts, " + bytes(c.bytesIn()),
                                c.packetsOut() + " pkts, " + bytes(c.bytesOut())))
                        .collect(ImmutableList.toImmutableList()));
    }

    /**
     * {@code host:port}, without {@link InetSocketAddress#toString()}'s leading slash.
     */
    /* package */ static String address(
            final InetSocketAddress address) {
        final String host = address.getAddress() != null
                ? InetAddresses.toAddrString(address.getAddress()) : address.getHostString();
        return (host.contains(":") ? "[" + host + "]" : host) + ":" + address.getPort();
    }

    /* package */ static String bytes(
            final long bytes) {
        double value = bytes;
        int unit = 0;
        while (value >= KIB && unit < UNITS.length - 1) {
            value /= KIB;
            unit++;
        }
        return unit == 0 ? bytes + " B" : String.format(Locale.US, "%.1f %s", value, UNITS[unit]);
    }

    /* package */ static String duration(
            final Duration duration) {
        final long seconds = Math.max(0L, duration.getSeconds());
        final long days = seconds / 86_400L;
        final long hours = (seconds % 86_400L) / 3_600L;
        final long minutes = (seconds % 3_600L) / 60L;
        final long secs = seconds % 60L;
        if (days > 0) {
            return String.format(Locale.US, "%dd %02dh %02dm", days, hours, minutes);
        }
        if (hours > 0) {
            return String.format(Locale.US, "%dh %02dm", hours, minutes);
        }
        if (minutes > 0) {
            return String.format(Locale.US, "%dm %02ds", minutes, secs);
        }
        return secs + "s";
    }

}
