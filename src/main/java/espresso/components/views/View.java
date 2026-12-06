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
     * @param enabled whether it may connect: false once disabled on its page, until enabled again
     *     or Espresso restarts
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
     * @param bars the bars' path, in {@link Charts#STRIP_CHART}'s viewBox; empty for none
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
     * @param device whether {@code client} is a configured device, so has a page to link to
     * @param what what happened, in words
     * @param style the CSS class for it: ok, warn or muted
     * @param peer from where
     * @param detail more about it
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
     * @param id a key for the connection that stays the same while it is open, e.g.
     *     "tcp-51034-17.253.144.10-443"
     * @param protocol "TCP", "UDP" or "QUIC"
     * @param style its CSS class: tcp, udp or quic
     * @param host the server's name, or empty if unknown
     * @param hostSource where the name came from: "TLS" (the connection's own server name) or
     *     "DNS" (what the device looked up), or empty
     * @param destination the server's address and port, e.g. "17.253.144.10:443"
     * @param state "connecting", "open", "closing" or "closed"
     * @param down what it has sent to the device, e.g. "1.2 MiB"
     * @param up what the device has sent on it
     * @param downBytes {@code down} in bytes, for sorting and rates
     * @param upBytes {@code up} in bytes
     * @param latency its lowest round trip to the device, e.g. "5.8 ms", or empty
     * @param server how long connecting to the server took, a round trip from Espresso to it, or
     *     empty (UDP, or not connected yet)
     * @param serverMicros {@code server} in microseconds, or -1
     * @param retransmitted the share of its data resent to the device, e.g. "2.1%", or empty if
     *     none was, or too little was sent to tell
     * @param age how long ago it opened, e.g. "3m 07s"
     * @param ageSeconds {@code age} in seconds
     * @param idle how long since it last carried anything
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
     * @param when when the newest was, e.g. "Nov 28 22:52:48"
     * @param protocol e.g. "UDP"
     * @param destination where they were going, e.g. "224.0.0.251:5353"
     * @param host the destination's name, if the device looked it up; may be empty
     * @param reason why, e.g. "multicast, which isn't relayed"
     * @param count how many since the server started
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
     * @param connected whether the device is connected
     * @param summary how many, of what, in words
     * @param connections the connections, busiest (most data either way) first
     * @param refused the packets it sent that weren't relayed, newest first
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
     * @param connected how many devices are connected right now
     * @param uptime how long the server has been up
     * @param build the build running
     * @param tiles the headline numbers
     * @param total every device's traffic together, as a chart in {@code totalChart}
     * @param totalDown traffic to every device in the last 24 hours
     * @param totalUp traffic from every device in the last 24 hours
     * @param devices every configured device, connected ones first, each charted in {@code chart}
     * @param warnings anything that needs attention; empty when everything is fine
     * @param events the newest events
     * @param chart each device's chart size
     * @param totalChart the size of the chart of every device together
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
     * @param devices every configured device, connected ones first
     */
    public record Devices(
            List<Device> devices) {

    }

    /**
     * One device's page.
     *
     * @param device the device, its traffic charted in {@code chart}
     * @param packets packets down and up since startup, e.g. "1200 / 900"
     * @param sas its IKE SAs right now
     * @param loss its retransmissions, charted in {@code strip}
     * @param connections its TCP connections, charted in {@code strip}
     * @param openConnections its connections open right now
     * @param events its log, newest first
     * @param chart the size of its traffic chart
     * @param strip the size of its retransmission and connection charts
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
     * @param events every event kept, newest first
     */
    public record ActivityLog(
            List<Event> events) {

    }

    /**
     * One of the gateway's forwards on the Forwarding page.
     *
     * @param name what it's called, or where it goes when it has no name
     * @param gateway where devices on the VPN connect, e.g. "10.77.0.1:8081"
     * @param to where it goes, e.g. "127.0.0.1:8081"
     * @param link a link to open it, e.g. "http://10.77.0.1:8081/" (https:// for a forward
     *     to TLS), when it has a path; null otherwise
     * @param devices the devices it's for, e.g. "Every device"
     * @param open its connections open now
     * @param opened its connections since startup
     * @param refused connections to it refused since startup, from devices it isn't for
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
     * @param gateway the gateway's address inside the tunnel, e.g. "10.77.0.1"
     * @param forwards the forwards; empty for none
     */
    public record Forwarding(
            String gateway,
            List<Forward> forwards) {

    }

    /**
     * The diagnostics page.
     *
     * @param server the running server
     * @param counters the server's counters since startup
     */
    public record Diagnostics(
            List<Row> server,
            List<Row> counters) {

    }

    private View() {
    }

}
