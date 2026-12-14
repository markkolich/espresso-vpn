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

import java.util.List;

/**
 * What each status page shows, as records: the JSON ({@code /api/v1/overview},
 * {@code /api/v1/devices} and so on) the Vue front end in {@code src/main/webapp} draws the
 * pages from. Numbers come formatted for display, as the pages show them; charts come as SVG path
 * data for the {@link Chart} each record names. The raw numbers are in
 * {@code /api/v1/clients/{id}/activity}.
 */
public final class View {

    /**
     * A chart's size: how many points, and the SVG viewBox they are drawn in.
     *
     * <p>{@code points}: the number of points across 24 hours. {@code width}: the viewBox width.
     * {@code height}: the viewBox height.
     */
    public record Chart(
            int points,
            int width,
            int height) {

    }

    /**
     * One of the overview's headline numbers.
     *
     * <p>{@code label}: what it is, e.g. "Down now". {@code value}: the number, e.g. "74.3".
     * {@code unit}: its unit, e.g. "Mbit/s". {@code detail}: a line of context under it; may be
     * empty.
     */
    public record Tile(
            String label,
            String value,
            String unit,
            String detail) {

    }

    /**
     * A label and its value.
     */
    public record Row(
            String label,
            String value) {

    }

    /**
     * One IKE SA, formatted for display.
     *
     * <p>{@code identity}: the client identity, or "-" before authentication. {@code virtualIp}:
     * the client's tunnel address. {@code peer}: where the client is now. {@code state}: the SA
     * state. {@code suite}: the IKE algorithms. {@code mobike}: "yes" or "no". {@code postQuantum}:
     * "yes" if a post-quantum preshared key is mixed into its keys, else "no". {@code age}: how
     * long ago the SA was created. {@code idle}: how long since the client was heard from.
     * {@code tunnels}: the Child SAs.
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
     * <p>{@code spis}: our SPI and the client's. {@code suite}: the ESP algorithms.
     * {@code retired}: whether a rekey has replaced it. {@code in}: traffic from the client.
     * {@code out}: traffic to the client.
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
     * <p>{@code id}: the device's identity. {@code enabled}: whether it may connect: false once
     * disabled on its page, until enabled again or Espresso restarts. {@code connected}: whether it
     * has an established SA right now. {@code postQuantum}: whether that SA has a post-quantum
     * preshared key mixed in. {@code virtualIp}: its tunnel address while connected, else "-".
     * {@code peer}: where it connects from while connected, else "-". {@code connectedFor}: how
     * long its current SA has been up, else "-". {@code downDay}: traffic sent to it in the last 24
     * hours. {@code upDay}: traffic received from it in the last 24 hours. {@code downTotal}:
     * traffic sent to it since startup. {@code upTotal}: traffic received from it since startup.
     * {@code connections}: successful connections since startup. {@code authFailures}: failed
     * authentications with its identity since startup. {@code traffic}: its last 24 hours, as a
     * chart. {@code latency}: its lowest round trip over the last few minutes, e.g. "38 ms", or
     * empty if it has sent no TCP traffic lately. {@code latencyTypical}: the median of its
     * per-minute lowest round trips over 24 hours, or empty. {@code internetLatency}: the lowest
     * round trip from this server to the internet over the last few minutes, timed by the device's
     * TCP connects, or empty. {@code internetTypical}: the median of those per minute over 24
     * hours, or empty. {@code retransmitted}: the share of TCP data sent to it in the last 24 hours
     * that had to be sent again, e.g. "0.4%", or empty if too little was sent to tell.
     * {@code connectionsOpen}: its TCP connections open right now. {@code connectionsOpened}: the
     * TCP connections it opened in the last 24 hours. {@code mix}: its last 24 hours of traffic by
     * protocol, biggest first; empty for none.
     */
    public record Device(
            String id,
            boolean enabled,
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
     * <p>{@code name}: the protocol, e.g. "QUIC". {@code style}: its CSS class. {@code percent}:
     * its share, e.g. "38%". {@code width}: its share as a CSS width, e.g. "38.2%". {@code bytes}:
     * how much, e.g. "1.2 GiB".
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
     * <p>{@code bars}: the bars' path, in {@link Charts#STRIP_CHART}'s viewBox; empty for none.
     * {@code summary}: what it shows, in words.
     */
    public record LossChart(
            String bars,
            String summary) {

    }

    /**
     * A device page's connections chart: TCP connections open (a line) and opened (bars), on one
     * scale.
     *
     * <p>{@code open}: the points of the line of the most open at once. {@code opened}: the bars'
     * path of connections opened per minute. {@code summary}: what it shows, in words.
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
     * <p>{@code down}: the points of the line for traffic to the device. {@code up}: the points of
     * the line for traffic from it. {@code latency}: the path of the line of latency to the device,
     * broken where nothing was measured; empty for none. {@code internet}: the path of the line of
     * latency to the internet, on the same scale as {@code latency} (its own, not the traffic's);
     * empty for none. {@code summary}: the totals and peak, in words. {@code peak}: the busiest
     * minute's average rate, either way, e.g. "74.3 Mbit/s", or empty if there was no traffic.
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
     * <p>{@code time}: when. {@code client}: who. {@code device}: whether {@code client} is a
     * configured device, so has a page to link to. {@code what}: what happened, in words.
     * {@code style}: the CSS class for it: ok, warn or muted. {@code peer}: from where.
     * {@code detail}: more about it.
     */
    public record Event(
            String time,
            String client,
            boolean device,
            String what,
            String style,
            String peer,
            String detail) {

    }

    /**
     * One of a device's open connections.
     *
     * <p>{@code id}: a key for the connection that stays the same while it is open, e.g.
     * "tcp-51034-17.253.144.10-443". {@code protocol}: "TCP", "UDP" or "QUIC". {@code style}: its
     * CSS class: tcp, udp or quic. {@code host}: the server's name, or empty if unknown.
     * {@code hostSource}: where the name came from: "TLS" (the connection's own server name) or
     * "DNS" (what the device looked up), or empty. {@code destination}: the server's address and
     * port, e.g. "17.253.144.10:443". {@code state}: "connecting", "open", "closing" or "closed".
     * {@code down}: what it has sent to the device, e.g. "1.2 MiB". {@code up}: what the device has
     * sent on it. {@code downBytes}: {@code down} in bytes, for sorting and rates. {@code upBytes}:
     * {@code up} in bytes. {@code latency}: its lowest round trip to the device, e.g. "5.8 ms", or
     * empty. {@code server}: how long connecting to the server took, a round trip from Espresso to
     * it, or empty (UDP, or not connected yet). {@code serverMicros}: {@code server} in
     * microseconds, or -1. {@code retransmitted}: the share of its data resent to the device, e.g.
     * "2.1%", or empty if none was, or too little was sent to tell. {@code age}: how long ago it
     * opened, e.g. "3m 07s". {@code ageSeconds}: {@code age} in seconds. {@code idle}: how long
     * since it last carried anything.
     */
    public record Connection(
            String id,
            String protocol,
            String style,
            String host,
            String hostSource,
            String destination,
            String state,
            String down,
            String up,
            long downBytes,
            long upBytes,
            String latency,
            String server,
            long serverMicros,
            String retransmitted,
            String age,
            long ageSeconds,
            String idle) {

    }

    /**
     * Packets of one kind a device sent that Espresso didn't relay.
     *
     * <p>{@code when}: when the newest was, e.g. "Nov 28 22:52:48". {@code protocol}: e.g. "UDP".
     * {@code destination}: where they were going, e.g. "224.0.0.251:5353". {@code host}: the
     * destination's name, if the device looked it up; may be empty. {@code reason}: why, e.g.
     * "multicast, which isn't relayed". {@code count}: how many since the server started.
     */
    public record Refused(
            String when,
            String protocol,
            String destination,
            String host,
            String reason,
            long count) {

    }

    /**
     * A device's open connections right now.
     *
     * <p>{@code connected}: whether the device is connected. {@code summary}: how many, of what, in
     * words. {@code connections}: the connections, busiest (most data either way) first.
     * {@code refused}: the packets it sent that weren't relayed, newest first.
     */
    public record OpenConnections(
            boolean connected,
            String summary,
            List<Connection> connections,
            List<Refused> refused) {

    }

    /**
     * The overview page.
     *
     * <p>{@code connected}: how many devices are connected right now. {@code uptime}: how long the
     * server has been up. {@code build}: the build running. {@code tiles}: the headline numbers.
     * {@code total}: every device's traffic together, as a chart in {@code totalChart}.
     * {@code totalDown}: traffic to every device in the last 24 hours. {@code totalUp}: traffic
     * from every device in the last 24 hours. {@code devices}: every configured device, connected
     * ones first, each charted in {@code chart}. {@code warnings}: anything that needs attention;
     * empty when everything is fine. {@code events}: the newest events. {@code chart}: each
     * device's chart size. {@code totalChart}: the size of the chart of every device together.
     */
    public record Overview(
            long connected,
            String uptime,
            String build,
            List<Tile> tiles,
            Sparkline total,
            String totalDown,
            String totalUp,
            List<Device> devices,
            List<String> warnings,
            List<Event> events,
            Chart chart,
            Chart totalChart) {

    }

    /**
     * The devices page.
     *
     * <p>{@code devices}: every configured device, connected ones first.
     */
    public record Devices(
            List<Device> devices) {

    }

    /**
     * One device's page.
     *
     * <p>{@code device}: the device, its traffic charted in {@code chart}. {@code packets}: packets
     * down and up since startup, e.g. "1200 / 900". {@code sas}: its IKE SAs right now.
     * {@code loss}: its retransmissions, charted in {@code strip}. {@code connections}: its TCP
     * connections, charted in {@code strip}. {@code openConnections}: its connections open right
     * now. {@code events}: its log, newest first. {@code chart}: the size of its traffic chart.
     * {@code strip}: the size of its retransmission and connection charts.
     */
    public record DeviceDetail(
            Device device,
            String packets,
            List<Sa> sas,
            LossChart loss,
            ConnectionsChart connections,
            OpenConnections openConnections,
            List<Event> events,
            Chart chart,
            Chart strip) {

    }

    /**
     * The activity page.
     *
     * <p>{@code events}: every event kept, newest first.
     */
    public record ActivityLog(
            List<Event> events) {

    }

    /**
     * One of the gateway's forwards on the Forwarding page.
     *
     * <p>{@code name}: what it's called, or where it goes when it has no name. {@code gateway}:
     * where devices on the VPN connect, e.g. "10.77.0.1:8081". {@code to}: where it goes, e.g.
     * "127.0.0.1:8081". {@code link}: a link to open it, e.g. "http://10.77.0.1:8081/" (https://
     * for a forward to TLS), when it has a path; null otherwise. {@code devices}: the devices it's
     * for, e.g. "Every device". {@code open}: its connections open now. {@code opened}: its
     * connections since startup. {@code refused}: connections to it refused since startup, from
     * devices it isn't for.
     */
    public record Forward(
            String name,
            String gateway,
            String to,
            String link,
            String devices,
            String open,
            String opened,
            String refused) {

    }

    /**
     * The Forwarding page: the gateway's ports relayed to services on this host or the local
     * network, in the order configured.
     *
     * <p>{@code gateway}: the gateway's address inside the tunnel, e.g. "10.77.0.1".
     * {@code forwards}: the forwards; empty for none.
     */
    public record Forwarding(
            String gateway,
            List<Forward> forwards) {

    }

    /**
     * The diagnostics page.
     *
     * <p>{@code server}: the running server. {@code counters}: the server's counters since startup.
     */
    public record Diagnostics(
            List<Row> server,
            List<Row> counters) {

    }

    private View() {
    }

}
