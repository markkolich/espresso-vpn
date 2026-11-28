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
import com.google.common.collect.Lists;
import com.google.common.net.InetAddresses;
import com.google.common.primitives.Longs;
import com.kolich.buildversion.BuildVersion;
import curacao.annotations.Controller;
import curacao.annotations.Injectable;
import curacao.annotations.Route;
import curacao.annotations.parameters.Path;
import curacao.freemarker.entities.FreeMarkerContent;
import espresso.components.config.ConfigSummary;
import espresso.components.freemarker.EspressoFreeMarkerContent;
import espresso.components.vpn.VpnServer;
import espresso.engine.metrics.Activity;
import espresso.engine.metrics.CounterHistory;
import espresso.engine.metrics.GaugeHistory;
import espresso.engine.metrics.LatencyHistory;
import espresso.engine.metrics.Protocol;
import espresso.engine.metrics.ThroughputMeter;
import espresso.engine.metrics.TrafficHistory;
import espresso.util.AdminAddress;
import espresso.util.PathSegments;

import java.lang.management.ManagementFactory;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.OptionalLong;

import static curacao.annotations.Route.Method.GET;
import static curacao.core.servlet.HttpStatus.SC_NOT_FOUND;
import static curacao.core.servlet.HttpStatus.SC_OK;

/**
 * The status pages, under one navigation bar: an overview (devices with their traffic, recent
 * activity, and any warnings), each device in detail, the full activity log, the configuration,
 * and diagnostics (the server and its counters). Like the rest of the admin API they listen on
 * localhost, and devices on the VPN reach them through the gateway
 * ({@code http://192.168.3.1/espresso/}, say), so they link to each client's profile.
 *
 * <p>Controllers pass preformatted strings (records), so the templates do no formatting.
 */
@Controller
public final class Index {

    /**
     * Where the pages live; absolute, so links work from any page, through the VPN's gateway
     * too.
     */
    private static final String BASE = "/espresso/";

    private static final DateTimeFormatter TIMESTAMP = DateTimeFormatter.ofPattern("HH:mm:ss", Locale.US)
            .withZone(ZoneId.systemDefault());

    private static final DateTimeFormatter EVENT_TIME = DateTimeFormatter.ofPattern("MMM d HH:mm:ss", Locale.US)
            .withZone(ZoneId.systemDefault());

    /**
     * The overview shows this many of the newest events; the Activity page has them all.
     */
    private static final int RECENT_EVENTS = 5;

    /**
     * The overview's charts: 96 points (15 minutes each) across the last 24 hours, stretched to
     * the page's width, so every device's chart lines up with the next.
     */
    /* package */ static final Chart OVERVIEW_CHART = new Chart(96, 288, 36);

    /**
     * A device's own page: 288 points, 5 minutes each.
     */
    /* package */ static final Chart DEVICE_CHART = new Chart(288, 720, 160);

    /**
     * The overview's chart of every device together: the same 96 points as each device's, so the
     * three line up, drawn taller.
     */
    /* package */ static final Chart TOTAL_CHART = new Chart(96, 288, 72);

    /**
     * A device page's smaller charts, retransmissions and connections: the same 288 points as its
     * traffic chart, so they line up under it.
     */
    /* package */ static final Chart STRIP_CHART = new Chart(288, 720, 48);

    /**
     * Fewer data segments than this in a chart point say nothing about loss: one resent of three
     * would read as 33%.
     */
    private static final long MIN_SEGMENTS = 20L;

    /**
     * The retransmission chart's scale goes at least this high, so a trace of loss looks small.
     */
    private static final double MIN_LOSS_SCALE = 0.05;

    private static final double PERCENT = 100.0;
    private static final double ONE_DECIMAL_BELOW_PERCENT = 10.0;
    private static final double TRACE_PERCENT = 0.1;

    /**
     * A device's latency "now": its lowest round trip over the last few minutes, so a device
     * that is connected but quiet for a minute still shows one.
     */
    private static final int RECENT_LATENCY_MINUTES = 5;

    /**
     * Headroom above a chart's highest latency, so a steady line sits below the top edge.
     */
    private static final double LATENCY_HEADROOM = 1.25;

    private static final double MICROS_PER_MILLI = 1_000.0;
    private static final double ONE_DECIMAL_BELOW_MILLIS = 10.0;

    private static final double BITS_PER_BYTE = 8.0;
    private static final double SECONDS_PER_MINUTE = 60.0;
    private static final double KILO = 1_000.0;
    private static final double MEGA = 1_000_000.0;

    private static final long KIB = 1024L;
    private static final String[] UNITS = {"B", "KiB", "MiB", "GiB", "TiB"};
    private static final String ESTABLISHED = "ESTABLISHED";

    private final VpnServer vpnServer_;
    private final ConfigSummary configSummary_;

    @Injectable
    public Index(
            final VpnServer vpnServer,
            final ConfigSummary configSummary) {
        vpnServer_ = vpnServer;
        configSummary_ = configSummary;
    }

    /**
     * A chart's size: how many points, and the SVG viewBox they are drawn in.
     *
     * @param points the number of points across 24 hours
     * @param width the viewBox width
     * @param height the viewBox height
     */
    public record Chart(
            int points,
            int width,
            int height) {

    }

    /**
     * One of the overview's headline numbers.
     *
     * @param label what it is, e.g. "Down now"
     * @param value the number, e.g. "74.3"
     * @param unit its unit, e.g. "Mbit/s"
     * @param detail a line of context under it; may be empty
     */
    public record Tile(
            String label,
            String value,
            String unit,
            String detail) {

    }

    /**
     * A label and its value.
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
     * @param postQuantum "yes" if a post-quantum preshared key is mixed into its keys, else "no"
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
            String postQuantum,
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
     * A configured device, with what it is doing now and has done since startup.
     *
     * @param id the device's identity
     * @param connected whether it has an established SA right now
     * @param postQuantum whether that SA has a post-quantum preshared key mixed in
     * @param virtualIp its tunnel address while connected, else "-"
     * @param peer where it connects from while connected, else "-"
     * @param connectedFor how long its current SA has been up, else "-"
     * @param downDay traffic sent to it in the last 24 hours
     * @param upDay traffic received from it in the last 24 hours
     * @param downTotal traffic sent to it since startup
     * @param upTotal traffic received from it since startup
     * @param connections successful connections since startup
     * @param authFailures failed authentications with its identity since startup
     * @param traffic its last 24 hours, as a chart
     * @param latency its lowest round trip over the last few minutes, e.g. "38 ms", or empty if
     *     it has sent no TCP traffic lately
     * @param latencyTypical the median of its per-minute lowest round trips over 24 hours, or empty
     * @param internetLatency the lowest round trip from this server to the internet over the last
     *     few minutes, timed by the device's TCP connects, or empty
     * @param internetTypical the median of those per minute over 24 hours, or empty
     * @param retransmitted the share of TCP data sent to it in the last 24 hours that had to be
     *     sent again, e.g. "0.4%", or empty if too little was sent to tell
     * @param connectionsOpen its TCP connections open right now
     * @param connectionsOpened the TCP connections it opened in the last 24 hours
     * @param mix its last 24 hours of traffic by protocol, biggest first; empty for none
     */
    public record Device(
            String id,
            boolean connected,
            boolean postQuantum,
            String virtualIp,
            String peer,
            String connectedFor,
            String downDay,
            String upDay,
            String downTotal,
            String upTotal,
            long connections,
            long authFailures,
            Sparkline traffic,
            String latency,
            String latencyTypical,
            String internetLatency,
            String internetTypical,
            String retransmitted,
            long connectionsOpen,
            long connectionsOpened,
            List<Share> mix) {

    }

    /**
     * One protocol's share of a device's traffic.
     *
     * @param name the protocol, e.g. "QUIC"
     * @param style its CSS class
     * @param percent its share, e.g. "38%"
     * @param width its share as a CSS width, e.g. "38.2%"
     * @param bytes how much, e.g. "1.2 GiB"
     */
    public record Share(
            String name,
            String style,
            String percent,
            String width,
            String bytes) {

    }

    /**
     * A device page's retransmission chart: bars of the share of TCP data resent.
     *
     * @param bars the bars' path, in {@link #STRIP_CHART}'s viewBox; empty for none
     * @param summary what it shows, in words
     */
    public record LossChart(
            String bars,
            String summary) {

    }

    /**
     * A device page's connections chart: TCP connections open (a line) and opened (bars), on one
     * scale.
     *
     * @param open the points of the line of the most open at once
     * @param opened the bars' path of connections opened per minute
     * @param summary what it shows, in words
     */
    public record ConnectionsChart(
            String open,
            String opened,
            String summary) {

    }

    /**
     * Two polylines, traffic to and from a device, for an inline SVG in a {@link Chart}'s
     * viewBox.
     *
     * @param down the points of the line for traffic to the device
     * @param up the points of the line for traffic from it
     * @param latency the path of the line of latency to the device, broken where nothing was
     *     measured; empty for none
     * @param internet the path of the line of latency to the internet, on the same scale as
     *     {@code latency} (its own, not the traffic's); empty for none
     * @param summary the totals and peak, in words
     * @param peak the busiest minute's average rate, either way, e.g. "74.3 Mbit/s", or empty if
     *     there was no traffic
     */
    public record Sparkline(
            String down,
            String up,
            String latency,
            String internet,
            String summary,
            String peak) {

    }

    /**
     * One entry of the activity log, formatted for display.
     *
     * @param time when
     * @param client who
     * @param what what happened, in words
     * @param style the CSS class for it: ok, warn or muted
     * @param peer from where
     * @param detail more about it
     */
    public record Event(
            String time,
            String client,
            String what,
            String style,
            String peer,
            String detail) {

    }

    // Pages

    @Route(value = "^/$",
            methods = GET)
    public FreeMarkerContent overview() throws Exception {
        final VpnServer.Stats stats = vpnServer_.getStats();
        final List<Activity.ClientSnapshot> activity = vpnServer_.getActivity();
        final List<Device> devices = devices(activity, OVERVIEW_CHART);
        final TrafficHistory.Snapshot total = combine(activity.stream()
                .map(Activity.ClientSnapshot::traffic)
                .collect(ImmutableList.toImmutableList()));
        final long[] totalDay = dayTotals(total);
        return page("templates/overview.ftl", "overview", "Espresso VPN", SC_OK)
                .withAttr("tiles", tiles(vpnServer_.getThroughput()))
                .withAttr("total", chart(total, TOTAL_CHART))
                .withAttr("totalChart", TOTAL_CHART)
                .withAttr("totalDown", bytes(totalDay[0]))
                .withAttr("totalUp", bytes(totalDay[1]))
                .withAttr("devices", devices)
                .withAttr("connected", devices.stream().filter(Device::connected).count())
                .withAttr("uptime", duration(Duration.ofMillis(ManagementFactory.getRuntimeMXBean().getUptime())))
                .withAttr("build", BuildVersion.getInstance().getBuildNumber())
                .withAttr("warnings", warnings(stats))
                .withAttr("events", events(vpnServer_.getRecentEvents(RECENT_EVENTS)))
                .withAttr("chart", OVERVIEW_CHART)
                .build();
    }

    @Route(value = "^/devices$",
            methods = GET)
    public FreeMarkerContent devicesPage() throws Exception {
        return page("templates/devices.ftl", "devices", "Devices · Espresso VPN", SC_OK)
                .withAttr("devices", devices(vpnServer_.getActivity(), OVERVIEW_CHART))
                .build();
    }

    @Route(value = "^/devices/(?<id>[^/]+)$",
            methods = GET)
    public FreeMarkerContent device(
            @Path("id") final String encodedId) throws Exception {
        final String id = PathSegments.decode(encodedId);
        final Optional<Device> device = devices(vpnServer_.getActivity(), DEVICE_CHART).stream()
                .filter(d -> d.id().equals(id))
                .findFirst();
        if (device.isEmpty()) {
            return page("templates/device.ftl", "devices", "Not found · Espresso VPN", SC_NOT_FOUND)
                    .withAttr("missing", id)
                    .build();
        }
        final List<Sa> sas = vpnServer_.listSas().stream()
                .filter(sa -> id.equals(sa.identity()))
                .map(Index::toSa)
                .collect(ImmutableList.toImmutableList());
        final Activity.ClientSnapshot activity = vpnServer_.getActivity(id).orElseThrow();
        return page("templates/device.ftl", "devices", id + " · Espresso VPN", SC_OK)
                .withAttr("device", device.get())
                .withAttr("loss", lossChart(activity.segments(), STRIP_CHART))
                .withAttr("connections", connectionsChart(activity.connectionsOpened(), activity.connectionsOpen(),
                        STRIP_CHART))
                .withAttr("strip", STRIP_CHART)
                .withAttr("sas", sas)
                .withAttr("packets", activity.packetsSent() + " / " + activity.packetsReceived())
                .withAttr("events", events(activity.events()))
                .withAttr("chart", DEVICE_CHART)
                .build();
    }

    @Route(value = "^/activity$",
            methods = GET)
    public FreeMarkerContent activity() throws Exception {
        return page("templates/activity.ftl", "activity", "Activity · Espresso VPN", SC_OK)
                .withAttr("events", events(vpnServer_.getRecentEvents(Integer.MAX_VALUE)))
                .build();
    }

    @Route(value = "^/config$",
            methods = GET)
    public FreeMarkerContent config() {
        return page("templates/config.ftl", "config", "Configuration · Espresso VPN", SC_OK)
                .withAttr("config", configSummary_.getSections())
                .build();
    }

    @Route(value = "^/diagnostics$",
            methods = GET)
    public FreeMarkerContent diagnostics() throws Exception {
        return page("templates/diagnostics.ftl", "diagnostics", "Diagnostics · Espresso VPN", SC_OK)
                .withAttr("server", server())
                .withAttr("counters", counters(vpnServer_.getStats()))
                .build();
    }

    private static FreeMarkerContent.Builder page(
            final String template,
            final String active,
            final String title,
            final int status) {
        return EspressoFreeMarkerContent.newHtmlBuilder(template, status)
                .withAttr("base", BASE)
                .withAttr("active", active)
                .withAttr("title", title)
                .withAttr("now", TIMESTAMP.format(Instant.now()));
    }

    // Building blocks

    /**
     * Every configured device, connected ones first, then by name.
     */
    private List<Device> devices(
            final List<Activity.ClientSnapshot> activity,
            final Chart chart) throws Exception {
        final List<VpnServer.SaView> sas = vpnServer_.listSas();
        final Instant now = Instant.now();
        return activity.stream()
                .map(client -> {
                    // A client may briefly hold two (a rekey); its newest established one is current.
                    final Optional<VpnServer.SaView> sa = sas.stream()
                            .filter(s -> client.id().equals(s.identity()) && ESTABLISHED.equals(s.state()))
                            .max(Comparator.comparing(VpnServer.SaView::created));
                    final long[] day = dayTotals(client.traffic());
                    final LatencyHistory.Snapshot latency = client.latency();
                    final LatencyHistory.Snapshot internet = client.internetLatency();
                    return new Device(client.id(), sa.isPresent(), sa.map(VpnServer.SaView::postQuantum).orElse(false),
                            sa.map(VpnServer.SaView::virtualIp).orElse("-"),
                            sa.map(s -> peer(s.peer())).orElse("-"),
                            sa.map(s -> duration(Duration.between(s.created(), now))).orElse("-"),
                            bytes(day[0]), bytes(day[1]), bytes(client.bytesSent()), bytes(client.bytesReceived()),
                            client.connections(), client.authFailures(),
                            chart(client.traffic(), latency, internet, chart),
                            milliseconds(latency.recent(RECENT_LATENCY_MINUTES)), milliseconds(typical(latency)),
                            milliseconds(internet.recent(RECENT_LATENCY_MINUTES)), milliseconds(typical(internet)),
                            retransmitted(client.segments().day(Activity.SEGMENTS),
                                    client.segments().day(Activity.RETRANSMITTED)),
                            client.connectionsOpen().current(), client.connectionsOpened().day(0), mix(client.mix()));
                })
                .sorted(Comparator.comparing((Device d) -> !d.connected()).thenComparing(Device::id))
                .collect(ImmutableList.toImmutableList());
    }

    /**
     * The overview's headline numbers: traffic down and up right now, and the 24-hour peak.
     */
    /* package */ static List<Tile> tiles(
            final ThroughputMeter.Snapshot throughput) {
        final String window = "last " + ThroughputMeter.WINDOW_SECONDS + " seconds";
        final String[] down = bitRate(throughput.down());
        final String[] up = bitRate(throughput.up());
        final String[] peak = bitRate(throughput.peakDown());
        final String[] peakUp = bitRate(throughput.peakUp());
        return ImmutableList.of(
                new Tile("Down now", down[0], down[1], window),
                new Tile("Up now", up[0], up[1], window),
                new Tile("Peak, 24 hours", peak[0], peak[1], "down; " + peakUp[0] + " " + peakUp[1] + " up"));
    }

    /**
     * A rate in bits per second as a number and its unit, as network speeds are given:
     * {"74.3", "Mbit/s"}, {"512", "kbit/s"}, {"0", "bit/s"}.
     */
    /* package */ static String[] bitRate(
            final long bitsPerSecond) {
        if (bitsPerSecond >= MEGA) {
            return new String[] {String.format(Locale.US, "%.1f", bitsPerSecond / MEGA), "Mbit/s"};
        }
        if (bitsPerSecond >= KILO) {
            return new String[] {String.format(Locale.US, "%.0f", bitsPerSecond / KILO), "kbit/s"};
        }
        return new String[] {String.valueOf(bitsPerSecond), "bit/s"};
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

    private static List<Event> events(
            final List<Activity.Event> events) {
        return events.stream().map(Index::toEvent).collect(ImmutableList.toImmutableList());
    }

    /**
     * The running server itself; how it is configured is in {@link ConfigSummary}.
     */
    private List<Row> server() {
        final BuildVersion build = BuildVersion.getInstance();
        final InetSocketAddress admin = AdminAddress.get();
        return ImmutableList.of(
                new Row("Version", build.getVersion() + " (" + build.getBuildNumber() + ", built "
                        + build.getTimestamp() + ")"),
                new Row("JVM", System.getProperty("java.runtime.version", System.getProperty("java.version"))
                        + ", " + Runtime.getRuntime().availableProcessors() + " CPUs, "
                        + bytes(Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory()) + " of "
                        + bytes(Runtime.getRuntime().maxMemory()) + " heap"),
                new Row("Uptime", duration(Duration.ofMillis(ManagementFactory.getRuntimeMXBean().getUptime()))),
                new Row("IKE listening on", address(vpnServer_.getListenAddress())),
                new Row("NAT-T and ESP listening on", address(vpnServer_.getNatTraversalListenAddress())),
                new Row("Admin API listening on", admin != null ? address(admin) : "-"));
    }

    private static List<Row> counters(
            final VpnServer.Stats s) {
        return ImmutableList.of(
                new Row("Connected clients", String.valueOf(s.connected())),
                new Row("Half-open IKE SAs", String.valueOf(s.halfOpen())),
                new Row("Virtual IPs in use", String.valueOf(s.addressesInUse())),
                new Row("COOKIE challenges sent", String.valueOf(s.cookiesSent())),
                new Row("Unknown SPI notifications sent", String.valueOf(s.unknownSpiNotifies())),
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
                new Row("Packets not sent", String.valueOf(s.sendDropped())),
                new Row("Dropped by a busy crypto thread", String.valueOf(s.cryptoDropped())));
    }

    private static Sa toSa(
            final VpnServer.SaView sa) {
        final Instant now = Instant.now();
        return new Sa(
                sa.identity() != null ? sa.identity() : "-",
                sa.virtualIp() != null ? sa.virtualIp() : "-",
                peer(sa.peer()),
                sa.state(),
                sa.suite(),
                sa.mobike() ? "yes" : "no",
                sa.postQuantum() ? "yes" : "no",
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

    private static String peer(
            final String peer) {
        return peer.startsWith("/") ? peer.substring(1) : peer;
    }

    /**
     * Traffic down (to the device) and up over the last 24 hours.
     */
    private static long[] dayTotals(
            final TrafficHistory.Snapshot traffic) {
        return new long[] {
            traffic.sent().stream().mapToLong(Long::longValue).sum(),
            traffic.received().stream().mapToLong(Long::longValue).sum(),
        };
    }

    /**
     * Sums the per-minute history into the chart's points and scales both lines to the busier
     * one's peak, so they compare.
     */
    /* package */ static Sparkline chart(
            final TrafficHistory.Snapshot traffic,
            final Chart chart) {
        return chart(traffic, null, null, chart);
    }

    /**
     * As {@link #chart(TrafficHistory.Snapshot, Chart)}, with the device's latency drawn over it,
     * to the device and to the internet, both on one scale of their own: where the two lines part
     * shows which half of the path is slow.
     *
     * @param latency the device's round trips, or null for no latency lines
     * @param internet the round trips to the internet, or null for no such line
     */
    /* package */ static Sparkline chart(
            final TrafficHistory.Snapshot traffic,
            final LatencyHistory.Snapshot latency,
            final LatencyHistory.Snapshot internet,
            final Chart chart) {
        final long[] down = downsample(traffic.sent(), chart.points());
        final long[] up = downsample(traffic.received(), chart.points());
        long peak = 0L;
        long totalDown = 0L;
        long totalUp = 0L;
        for (int i = 0; i < chart.points(); i++) {
            peak = Math.max(peak, Math.max(down[i], up[i]));
            totalDown += down[i];
            totalUp += up[i];
        }
        // The peak rate comes from the per-minute history, the finest there is: averaged over a whole
        // chart point, a minute's burst would read as a fraction of what it was.
        final long busiestMinute = Math.max(max(traffic.sent()), max(traffic.received()));
        final String peakRate = busiestMinute > 0 ? rate(busiestMinute, 1) : "";
        final OptionalLong typical = latency != null ? typical(latency) : OptionalLong.empty();
        final OptionalLong typicalInternet = internet != null ? typical(internet) : OptionalLong.empty();
        final String internetSummary = (typical.isPresent() ? ", " : "; typical latency ")
                + milliseconds(typicalInternet) + " to the internet";
        final String summary = "Last 24 hours: " + bytes(totalDown) + " down, " + bytes(totalUp) + " up"
                + (busiestMinute > 0 ? "; busiest minute " + bytes(busiestMinute) + " (" + peakRate + ")" : "")
                + (typical.isPresent() ? "; typical latency " + milliseconds(typical) + " to the device" : "")
                + (typicalInternet.isPresent() ? internetSummary : "");
        final long[] lowest = latency != null ? lowestPerPoint(latency, chart.points()) : new long[0];
        final long[] lowestInternet = internet != null ? lowestPerPoint(internet, chart.points()) : new long[0];
        final long highest = Math.max(highest(lowest), highest(lowestInternet));
        return new Sparkline(points(down, peak, chart), points(up, peak, chart),
                latencyLine(lowest, highest, chart), latencyLine(lowestInternet, highest, chart), summary, peakRate);
    }

    /**
     * The share of data segments that were retransmissions, e.g. "0.4%", or empty if too few
     * were sent to tell.
     */
    /* package */ static String retransmitted(
            final long segments,
            final long retransmitted) {
        return segments < MIN_SEGMENTS ? "" : percent((double) retransmitted / segments);
    }

    /**
     * A share as a percentage: "0%", "<0.1%", "0.4%", "12%".
     */
    /* package */ static String percent(
            final double fraction) {
        final double percent = fraction * PERCENT;
        if (percent <= 0.0) {
            return "0%";
        }
        if (percent < TRACE_PERCENT) {
            return "<0.1%";
        }
        return String.format(Locale.US, percent < ONE_DECIMAL_BELOW_PERCENT ? "%.1f%%" : "%.0f%%", percent);
    }

    /**
     * A device's traffic over the last 24 hours by protocol, biggest first, leaving out what it
     * didn't use.
     */
    /* package */ static List<Share> mix(
            final CounterHistory.Snapshot mix) {
        final long total = Arrays.stream(Protocol.values()).mapToLong(p -> mix.day(p.ordinal())).sum();
        if (total == 0L) {
            return ImmutableList.of();
        }
        return Arrays.stream(Protocol.values())
                .filter(p -> mix.day(p.ordinal()) > 0L)
                .sorted(Comparator.comparingLong((Protocol p) -> mix.day(p.ordinal())).reversed())
                .map(p -> {
                    final double fraction = (double) mix.day(p.ordinal()) / total;
                    final String name = p == Protocol.OTHER ? "Other" : p.name();
                    return new Share(name, p.name().toLowerCase(Locale.US),
                            fraction * PERCENT < 1.0 ? "<1%" : String.format(Locale.US, "%.0f%%", fraction * PERCENT),
                            String.format(Locale.US, "%.1f%%", fraction * PERCENT), bytes(mix.day(p.ordinal())));
                })
                .collect(ImmutableList.toImmutableList());
    }

    /**
     * Bars of each chart point's share of TCP data resent to the device, scaled to the worst of
     * them but never below {@link #MIN_LOSS_SCALE}. Points with too little data to tell have none.
     */
    /* package */ static LossChart lossChart(
            final CounterHistory.Snapshot segments,
            final Chart chart) {
        final long[] sent = downsample(segments.series(Activity.SEGMENTS), chart.points());
        final long[] resent = downsample(segments.series(Activity.RETRANSMITTED), chart.points());
        double worst = 0.0;
        for (int i = 0; i < sent.length; i++) {
            if (sent[i] >= MIN_SEGMENTS) {
                worst = Math.max(worst, (double) resent[i] / sent[i]);
            }
        }
        final double scale = Math.max(worst, MIN_LOSS_SCALE);
        final double height = chart.height() - 2.0;
        final double step = (double) chart.width() / (chart.points() - 1);
        final StringBuilder bars = new StringBuilder();
        for (int i = 0; i < sent.length; i++) {
            if (sent[i] >= MIN_SEGMENTS && resent[i] > 0) {
                final double y = 1.0 + height - (double) resent[i] / sent[i] * height / scale;
                if (!bars.isEmpty()) {
                    bars.append(' ');
                }
                bars.append(String.format(Locale.US, "M%.1f,%.1f V%.1f", i * step, 1.0 + height, y));
            }
        }
        final long daySent = segments.day(Activity.SEGMENTS);
        final long dayResent = segments.day(Activity.RETRANSMITTED);
        final String summary;
        if (daySent < MIN_SEGMENTS) {
            summary = "Too little TCP data sent in the last 24 hours to tell";
        } else if (dayResent == 0L) {
            summary = "Nothing resent in the last 24 hours";
        } else {
            final int minutes = segments.series(Activity.SEGMENTS).size() / chart.points();
            summary = retransmitted(daySent, dayResent) + " resent in the last 24 hours; worst " + minutes
                    + " minutes " + percent(worst);
        }
        return new LossChart(bars.toString(), summary);
    }

    /**
     * Each chart point's most TCP connections open at once (a line) and connections opened per
     * minute (bars), on one scale.
     */
    /* package */ static ConnectionsChart connectionsChart(
            final CounterHistory.Snapshot opened,
            final GaugeHistory.Snapshot open,
            final Chart chart) {
        final List<Long> openedMinutes = opened.series(0);
        final int perPoint = Math.max(1, openedMinutes.size() / chart.points());
        final long[] openedPerPoint = downsample(openedMinutes, chart.points());
        final long[] mostOpen = new long[chart.points()];
        for (int i = 0; i < open.peaks().size(); i++) {
            final int point = Math.min(chart.points() - 1, i / perPoint);
            mostOpen[point] = Math.max(mostOpen[point], open.peaks().get(i));
        }
        final double[] openedPerMinute = Arrays.stream(openedPerPoint).mapToDouble(n -> (double) n / perPoint)
                .toArray();
        final double scale = Math.max(1.0, Math.max(Arrays.stream(mostOpen).max().orElse(0L),
                Arrays.stream(openedPerMinute).max().orElse(0.0)));
        final double height = chart.height() - 2.0;
        final double step = (double) chart.width() / (chart.points() - 1);
        final StringBuilder line = new StringBuilder();
        final StringBuilder bars = new StringBuilder();
        for (int i = 0; i < chart.points(); i++) {
            if (i > 0) {
                line.append(' ');
            }
            line.append(String.format(Locale.US, "%.1f,%.1f", i * step, 1.0 + height - mostOpen[i] * height / scale));
            if (openedPerMinute[i] > 0.0) {
                if (!bars.isEmpty()) {
                    bars.append(' ');
                }
                bars.append(String.format(Locale.US, "M%.1f,%.1f V%.1f", i * step, 1.0 + height,
                        1.0 + height - openedPerMinute[i] * height / scale));
            }
        }
        final long peakOpen = open.peaks().stream().mapToLong(Long::longValue).max().orElse(0L);
        final long busiest = max(openedMinutes);
        final long day = opened.day(0);
        final String summary = open.current() + " open now, at most " + peakOpen + " at once; " + day
                + " opened in the last 24 hours" + (busiest > 0 ? ", " + busiest + " in the busiest minute" : "");
        return new ConnectionsChart(line.toString(), bars.toString(), summary);
    }

    /**
     * A latency line on its own scale: see {@link #latencyLine(long[], long, Chart)}.
     */
    /* package */ static String latencyPath(
            final LatencyHistory.Snapshot latency,
            final Chart chart) {
        final long[] lowest = lowestPerPoint(latency, chart.points());
        return latencyLine(lowest, highest(lowest), chart);
    }

    /**
     * Each chart point's lowest round trip, or {@link LatencyHistory#NONE}.
     */
    private static long[] lowestPerPoint(
            final LatencyHistory.Snapshot latency,
            final int points) {
        final List<Long> minutes = latency.lowestMicros();
        final long[] lowest = new long[points];
        Arrays.fill(lowest, LatencyHistory.NONE);
        final int perPoint = Math.max(1, minutes.size() / points);
        for (int i = 0; i < minutes.size(); i++) {
            final int point = Math.min(points - 1, i / perPoint);
            final long micros = minutes.get(i);
            if (micros != LatencyHistory.NONE && (lowest[point] == LatencyHistory.NONE || micros < lowest[point])) {
                lowest[point] = micros;
            }
        }
        return lowest;
    }

    private static long highest(
            final long... lowest) {
        return Arrays.stream(lowest).max().orElse(LatencyHistory.NONE);
    }

    /**
     * A latency line: each chart point's lowest round trip, scaled to {@code highest}, and broken
     * (a new subpath) wherever there was none, so a quiet hour isn't drawn as zero.
     */
    private static String latencyLine(
            final long[] lowest,
            final long highest,
            final Chart chart) {
        if (highest == LatencyHistory.NONE || Arrays.stream(lowest).allMatch(micros -> micros == LatencyHistory.NONE)) {
            return "";
        }
        final double height = chart.height() - 2.0;
        final double scale = Math.max(1L, highest) * LATENCY_HEADROOM;
        final double step = (double) chart.width() / (lowest.length - 1);
        final StringBuilder sb = new StringBuilder(lowest.length * 12);
        boolean drawing = false;
        for (int i = 0; i < lowest.length; i++) {
            if (lowest[i] == LatencyHistory.NONE) {
                drawing = false;
                continue;
            }
            final double y = 1.0 + height - lowest[i] * height / scale;
            final String xy = String.format(Locale.US, "%.1f,%.1f", i * step, y);
            if (!sb.isEmpty()) {
                sb.append(' ');
            }
            // A point on its own is a zero-length segment, which the round line cap draws as a dot.
            sb.append(drawing ? "L" : "M").append(xy).append(drawing ? "" : " L" + xy);
            drawing = true;
        }
        return sb.toString();
    }

    /**
     * The median of the per-minute lowest round trips: what the device's latency usually is.
     */
    /* package */ static OptionalLong typical(
            final LatencyHistory.Snapshot latency) {
        final long[] measured = latency.lowestMicros().stream()
                .mapToLong(Long::longValue)
                .filter(micros -> micros != LatencyHistory.NONE)
                .sorted()
                .toArray();
        return measured.length == 0 ? OptionalLong.empty() : OptionalLong.of(measured[measured.length / 2]);
    }

    /**
     * A round trip in milliseconds: one decimal below 10 ms, as Wi-Fi at home is, else whole.
     */
    /* package */ static String milliseconds(
            final long micros) {
        final double millis = micros / MICROS_PER_MILLI;
        return String.format(Locale.US, millis < ONE_DECIMAL_BELOW_MILLIS ? "%.1f ms" : "%.0f ms", millis);
    }

    /**
     * As {@link #milliseconds(long)}, or empty for nothing measured.
     */
    private static String milliseconds(
            final OptionalLong micros) {
        return micros.isPresent() ? milliseconds(micros.getAsLong()) : "";
    }

    private static long max(
            final List<Long> values) {
        return values.stream().mapToLong(Long::longValue).max().orElse(0L);
    }

    /**
     * Every device's traffic together, minute by minute.
     */
    /* package */ static TrafficHistory.Snapshot combine(
            final List<TrafficHistory.Snapshot> snapshots) {
        final long[] sent = new long[TrafficHistory.BUCKETS];
        final long[] received = new long[TrafficHistory.BUCKETS];
        for (final TrafficHistory.Snapshot snapshot : snapshots) {
            for (int i = 0; i < TrafficHistory.BUCKETS; i++) {
                sent[i] += snapshot.sent().get(i);
                received[i] += snapshot.received().get(i);
            }
        }
        return new TrafficHistory.Snapshot(TrafficHistory.BUCKET_MILLIS, Longs.asList(received), Longs.asList(sent));
    }

    /**
     * The average rate of {@code bytes} over {@code minutes}, in bits per second as network speeds
     * are given: "74.3 Mbit/s", "512 kbit/s".
     */
    /* package */ static String rate(
            final long bytes,
            final long minutes) {
        final double bitsPerSecond = bytes * BITS_PER_BYTE / (minutes * SECONDS_PER_MINUTE);
        if (bitsPerSecond >= MEGA) {
            return String.format(Locale.US, "%.1f Mbit/s", bitsPerSecond / MEGA);
        }
        if (bitsPerSecond >= KILO) {
            return String.format(Locale.US, "%.0f kbit/s", bitsPerSecond / KILO);
        }
        return String.format(Locale.US, "%.0f bit/s", bitsPerSecond);
    }

    private static long[] downsample(
            final List<Long> buckets,
            final int count) {
        final long[] points = new long[count];
        final int perPoint = Math.max(1, buckets.size() / count);
        for (int i = 0; i < buckets.size(); i++) {
            points[Math.min(count - 1, i / perPoint)] += buckets.get(i);
        }
        return points;
    }

    private static String points(
            final long[] values,
            final long peak,
            final Chart chart) {
        // A 1 unit margin top and bottom, so a line at either edge isn't clipped.
        final double height = chart.height() - 2.0;
        final double step = (double) chart.width() / (values.length - 1);
        final StringBuilder sb = new StringBuilder(values.length * 10);
        for (int i = 0; i < values.length; i++) {
            final double y = 1.0 + height - (peak > 0 ? values[i] * height / peak : 0.0);
            if (i > 0) {
                sb.append(' ');
            }
            sb.append(String.format(Locale.US, "%.1f,%.1f", i * step, y));
        }
        return sb.toString();
    }

    private static Event toEvent(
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
        return new Event(EVENT_TIME.format(event.time()), event.client(), what, style, event.peer(),
                event.detail());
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
