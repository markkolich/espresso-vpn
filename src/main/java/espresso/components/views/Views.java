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

package espresso.components.views;

import com.google.common.collect.ImmutableList;
import com.google.common.collect.Lists;
import com.kolich.buildversion.BuildVersion;
import curacao.annotations.Component;
import curacao.annotations.Injectable;
import espresso.components.config.ConfigSummary;
import espresso.components.vpn.VpnServer;
import espresso.engine.metrics.Activity;
import espresso.engine.metrics.LatencyHistory;
import espresso.engine.metrics.ThroughputMeter;
import espresso.engine.metrics.TrafficHistory;
import espresso.util.AdminAddress;

import java.lang.management.ManagementFactory;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * Builds what each status page shows, {@link View}'s records, from the VPN server's state: the
 * HTML pages render them and the dashboard API serves them as JSON, so the two always agree.
 */
@Component
public final class Views {

    private final VpnServer vpnServer_;

    private static final DateTimeFormatter EVENT_TIME = DateTimeFormatter.ofPattern("MMM d HH:mm:ss", Locale.US)
            .withZone(ZoneId.systemDefault());

    /**
     * The overview shows this many of the newest events; the Activity page has them all.
     */
    private static final int RECENT_EVENTS = 5;

    /**
     * A device's latency "now": its lowest round trip over the last few minutes, so a device
     * that is connected but quiet for a minute still shows one.
     */
    private static final int RECENT_LATENCY_MINUTES = 5;
    private static final String ESTABLISHED = "ESTABLISHED";

    @Injectable
    public Views(
            final VpnServer vpnServer) {
        vpnServer_ = vpnServer;
    }

    public View.Overview overview() throws Exception {
        final List<Activity.ClientSnapshot> activity = vpnServer_.getActivity();
        final List<View.Device> devices = summaries(activity, Charts.OVERVIEW_CHART);
        final TrafficHistory.Snapshot total = Charts.combine(activity.stream()
                .map(Activity.ClientSnapshot::traffic)
                .collect(ImmutableList.toImmutableList()));
        final long[] totalDay = Charts.dayTotals(total);
        return new View.Overview(
                devices.stream().filter(View.Device::connected).count(),
                uptime(),
                BuildVersion.getInstance().getBuildNumber(),
                tiles(vpnServer_.getThroughput()),
                Charts.chart(total, Charts.TOTAL_CHART),
                Formats.bytes(totalDay[0]),
                Formats.bytes(totalDay[1]),
                devices,
                warnings(vpnServer_.getStats()),
                events(vpnServer_.getRecentEvents(RECENT_EVENTS)),
                Charts.OVERVIEW_CHART,
                Charts.TOTAL_CHART);
    }

    public View.Devices devices() throws Exception {
        return new View.Devices(summaries(vpnServer_.getActivity(), Charts.OVERVIEW_CHART));
    }

    /**
     * One device's page, or empty if no such device is configured.
     */
    public Optional<View.DeviceDetail> device(
            final String id) throws Exception {
        final Optional<Activity.ClientSnapshot> activity = vpnServer_.getActivity(id);
        if (activity.isEmpty()) {
            return Optional.empty();
        }
        final Activity.ClientSnapshot client = activity.get();
        final View.Device device = summaries(ImmutableList.of(client), Charts.DEVICE_CHART).get(0);
        final List<View.Sa> sas = vpnServer_.listSas().stream()
                .filter(sa -> id.equals(sa.identity()))
                .map(Views::toSa)
                .collect(ImmutableList.toImmutableList());
        return Optional.of(new View.DeviceDetail(
                device,
                client.packetsSent() + " / " + client.packetsReceived(),
                sas,
                Charts.lossChart(client.segments(), Charts.STRIP_CHART),
                Charts.connectionsChart(client.connectionsOpened(), client.connectionsOpen(), Charts.STRIP_CHART),
                events(client.events()),
                Charts.DEVICE_CHART,
                Charts.STRIP_CHART));
    }

    public View.ActivityLog activity() throws Exception {
        return new View.ActivityLog(events(vpnServer_.getRecentEvents(Integer.MAX_VALUE)));
    }

    public View.Diagnostics diagnostics() throws Exception {
        return new View.Diagnostics(server(), counters(vpnServer_.getStats()));
    }

    /**
     * Every configured device, connected ones first, then by name.
     */
    private List<View.Device> summaries(
            final List<Activity.ClientSnapshot> activity,
            final View.Chart chart) throws Exception {
        final List<VpnServer.SaView> sas = vpnServer_.listSas();
        final Instant now = Instant.now();
        return activity.stream()
                .map(client -> {
                    // A client may briefly hold two (a rekey); its newest established one is current.
                    final Optional<VpnServer.SaView> sa = sas.stream()
                            .filter(s -> client.id().equals(s.identity()) && ESTABLISHED.equals(s.state()))
                            .max(Comparator.comparing(VpnServer.SaView::created));
                    final long[] day = Charts.dayTotals(client.traffic());
                    final LatencyHistory.Snapshot latency = client.latency();
                    final LatencyHistory.Snapshot internet = client.internetLatency();
                    return new View.Device(client.id(), sa.isPresent(),
                            sa.map(VpnServer.SaView::postQuantum).orElse(false),
                            sa.map(VpnServer.SaView::virtualIp).orElse("-"),
                            sa.map(s -> Formats.peer(s.peer())).orElse("-"),
                            sa.map(s -> Formats.duration(Duration.between(s.created(), now))).orElse("-"),
                            Formats.bytes(day[0]), Formats.bytes(day[1]),
                            Formats.bytes(client.bytesSent()), Formats.bytes(client.bytesReceived()),
                            client.connections(), client.authFailures(),
                            Charts.chart(client.traffic(), latency, internet, chart),
                            Formats.milliseconds(latency.recent(RECENT_LATENCY_MINUTES)),
                            Formats.milliseconds(Charts.typical(latency)),
                            Formats.milliseconds(internet.recent(RECENT_LATENCY_MINUTES)),
                            Formats.milliseconds(Charts.typical(internet)),
                            Charts.retransmitted(client.segments().day(Activity.SEGMENTS),
                                    client.segments().day(Activity.RETRANSMITTED)),
                            client.connectionsOpen().current(), client.connectionsOpened().day(0),
                            Charts.mix(client.mix()));
                })
                .sorted(Comparator.comparing((View.Device d) -> !d.connected()).thenComparing(View.Device::id))
                .collect(ImmutableList.toImmutableList());
    }

    /**
     * The overview's headline numbers: traffic down and up right now, and the 24-hour peak.
     */
    /* package */ static List<View.Tile> tiles(
            final ThroughputMeter.Snapshot throughput) {
        final String window = "last " + ThroughputMeter.WINDOW_SECONDS + " seconds";
        final String[] down = Formats.bitRate(throughput.down());
        final String[] up = Formats.bitRate(throughput.up());
        final String[] peak = Formats.bitRate(throughput.peakDown());
        final String[] peakUp = Formats.bitRate(throughput.peakUp());
        return ImmutableList.of(
                new View.Tile("Down now", down[0], down[1], window),
                new View.Tile("Up now", up[0], up[1], window),
                new View.Tile("Peak, 24 hours", peak[0], peak[1], "down; " + peakUp[0] + " " + peakUp[1] + " up"));
    }

    /**
     * Only what needs attention: nothing at all when everything is fine.
     */
    private static List<String> warnings(
            final VpnServer.Stats s) {
        final List<String> warnings = Lists.newArrayList();
        if (s.ikeAuthFailures() > 0) {
            warnings.add(s.ikeAuthFailures() + " failed login" + (s.ikeAuthFailures() == 1 ? "" : "s")
                    + " since startup");
        }
        if (s.espAuthFailures() > 0) {
            warnings.add(s.espAuthFailures() + " ESP packets failed authentication");
        }
        if (s.cryptoDropped() > 0) {
            warnings.add(s.cryptoDropped() + " packets dropped by a busy crypto thread");
        }
        return ImmutableList.copyOf(warnings);
    }

    private static List<View.Event> events(
            final List<Activity.Event> events) {
        return events.stream().map(Views::toEvent).collect(ImmutableList.toImmutableList());
    }

    /**
     * The running server itself; how it is configured is in {@link ConfigSummary}.
     */
    private List<View.Row> server() {
        final BuildVersion build = BuildVersion.getInstance();
        final InetSocketAddress admin = AdminAddress.get();
        return ImmutableList.of(
                new View.Row("Version", build.getVersion() + " (" + build.getBuildNumber() + ", built "
                        + build.getTimestamp() + ")"),
                new View.Row("JVM", System.getProperty("java.runtime.version", System.getProperty("java.version"))
                        + ", " + Runtime.getRuntime().availableProcessors() + " CPUs, "
                        + Formats.bytes(Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory()) + " of "
                        + Formats.bytes(Runtime.getRuntime().maxMemory()) + " heap"),
                new View.Row("Uptime", uptime()),
                new View.Row("IKE listening on", Formats.address(vpnServer_.getListenAddress())),
                new View.Row("NAT-T and ESP listening on", Formats.address(vpnServer_.getNatTraversalListenAddress())),
                new View.Row("Admin API listening on", admin != null ? Formats.address(admin) : "-"));
    }

    private static String uptime() {
        return Formats.duration(Duration.ofMillis(ManagementFactory.getRuntimeMXBean().getUptime()));
    }

    private static List<View.Row> counters(
            final VpnServer.Stats s) {
        return ImmutableList.of(
                new View.Row("Connected clients", String.valueOf(s.connected())),
                new View.Row("Half-open IKE SAs", String.valueOf(s.halfOpen())),
                new View.Row("Virtual IPs in use", String.valueOf(s.addressesInUse())),
                new View.Row("COOKIE challenges sent", String.valueOf(s.cookiesSent())),
                new View.Row("Unknown SPI notifications sent", String.valueOf(s.unknownSpiNotifies())),
                new View.Row("TCP data buffered", Formats.bytes(s.bufferedBytes())),
                new View.Row("IKE SAs established", String.valueOf(s.ikeSasEstablished())),
                new View.Row("Authentication failures", String.valueOf(s.ikeAuthFailures())),
                new View.Row("Rekeys", String.valueOf(s.rekeys())),
                new View.Row("IKE messages (dropped)", s.ikeMessages() + " (" + s.ikeDropped() + ")"),
                new View.Row("ESP packets", String.valueOf(s.espPackets())),
                new View.Row("ESP failures: auth / replay / unknown SPI",
                        s.espAuthFailures() + " / " + s.espReplays() + " / " + s.espDropped()),
                new View.Row("TCP flows: open / total", s.tcpFlows() + " / " + s.tcpFlowsOpened()),
                new View.Row("UDP flows: open / total", s.udpFlows() + " / " + s.udpFlowsOpened()),
                new View.Row("Refused by the network stack", String.valueOf(s.netRefused())),
                new View.Row("Datagrams / NAT keepalives / malformed",
                        s.datagrams() + " / " + s.natKeepalives() + " / " + s.malformed()),
                new View.Row("Packets not sent", String.valueOf(s.sendDropped())),
                new View.Row("Dropped by a busy crypto thread", String.valueOf(s.cryptoDropped())));
    }

    private static View.Sa toSa(
            final VpnServer.SaView sa) {
        final Instant now = Instant.now();
        return new View.Sa(
                sa.identity() != null ? sa.identity() : "-",
                sa.virtualIp() != null ? sa.virtualIp() : "-",
                Formats.peer(sa.peer()),
                sa.state(),
                sa.suite(),
                sa.mobike() ? "yes" : "no",
                sa.postQuantum() ? "yes" : "no",
                Formats.duration(Duration.between(sa.created(), now)),
                Formats.duration(Duration.ofSeconds(sa.idleSeconds())),
                sa.children().stream()
                        .map(c -> new View.Tunnel(
                                c.inboundSpi() + " / " + c.outboundSpi(),
                                c.suite(),
                                c.retired(),
                                c.packetsIn() + " pkts, " + Formats.bytes(c.bytesIn()),
                                c.packetsOut() + " pkts, " + Formats.bytes(c.bytesOut())))
                        .collect(ImmutableList.toImmutableList()));
    }

    private static View.Event toEvent(
            final Activity.Event event) {
        final String what;
        final String style;
        switch (event.kind()) {
            case CONNECTED -> {
                what = "connected";
                style = "ok";
            }
            case DISCONNECTED -> {
                what = "disconnected";
                style = "muted";
            }
            case TIMED_OUT -> {
                what = "timed out";
                style = "warn";
            }
            case REPLACED -> {
                what = "replaced by a new connection";
                style = "muted";
            }
            case MOVED -> {
                what = "moved";
                style = "muted";
            }
            default -> {
                what = "authentication failed";
                style = "warn";
            }
        }
        return new View.Event(EVENT_TIME.format(event.time()), event.client(), what, style, event.peer(),
                event.detail());
    }

}
