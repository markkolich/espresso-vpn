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

package espresso.controllers;

import com.google.common.collect.ImmutableMap;
import com.google.common.collect.ImmutableSet;
import com.kolich.buildversion.BuildVersion;
import curacao.annotations.Controller;
import curacao.annotations.Injectable;
import curacao.annotations.Route;
import curacao.freemarker.entities.Utf8TextEntity;
import espresso.components.vpn.SaView;
import espresso.components.vpn.VpnServer;
import espresso.engine.metrics.Activity;
import espresso.engine.metrics.GaugeHistory;
import espresso.engine.metrics.PrometheusText;
import espresso.engine.metrics.Protocol;

import java.lang.management.GarbageCollectorMXBean;
import java.lang.management.ManagementFactory;
import java.lang.management.MemoryMXBean;
import java.lang.management.MemoryUsage;
import java.lang.management.OperatingSystemMXBean;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.ToLongFunction;

import static curacao.annotations.Route.Method.GET;

/**
 * Prometheus metrics at {@code /metrics}: the server's counters, each configured client's
 * traffic and connections, and a few JVM basics. Everything comes from memory and starts again
 * from zero when the server restarts, which Prometheus handles as a counter reset.
 *
 * <pre>
 *   curl -u foobar http://localhost:8080/espresso/metrics
 * </pre>
 */
@Controller
public final class Metrics extends AbstractController {

    private static final String COUNTER = "counter";
    private static final String GAUGE = "gauge";
    private static final String CLIENT = "client";
    private static final double MILLIS_PER_SECOND = 1_000.0;
    private static final double NANOS_PER_SECOND = 1_000_000_000.0;
    private static final double MICROS_PER_SECOND = 1_000_000.0;
    private static final int RECENT_LATENCY_MINUTES = 5;

    private final VpnServer vpnServer_;

    @Injectable
    public Metrics(
            final VpnServer vpnServer) {
        vpnServer_ = vpnServer;
    }

    @Route(value = "^/metrics$",
            methods = GET)
    public Utf8TextEntity metrics() throws Exception {
        final PrometheusText out = new PrometheusText();
        server(out, vpnServer_.getStats(), vpnServer_.getUnknownAuthFailures());
        clients(out, vpnServer_.getActivity(), connected(vpnServer_.listSas()));
        jvm(out);

        return new Utf8TextEntity.Builder(PrometheusText.MEDIA_TYPE)
                .setBody(out.toString())
                .build();
    }

    private static void server(
            final PrometheusText out,
            final VpnServer.Stats s,
            final long unknownAuthFailures) {
        final BuildVersion build = BuildVersion.getInstance();
        final Map<String, String> version = ImmutableMap.of("version", build.getVersion(),
                "build", build.getBuildNumber());
        out.metric("espresso_build_info", GAUGE, "Espresso's version and build.")
                .sample("espresso_build_info", version, 1);
        out.gauge("espresso_clients_connected", "Clients connected right now.", s.connected())
                .gauge("espresso_ike_sas_half_open", "IKE SAs waiting for IKE_AUTH.", s.halfOpen())
                .gauge("espresso_virtual_ips_in_use", "Virtual IPs allocated from the pool.", s.addressesInUse())
                .gauge("espresso_tcp_buffered_bytes", "TCP buffer memory the network stack holds, both directions.",
                        s.bufferedBytes())
                .gauge("espresso_tcp_flows", "Open TCP flows.", s.tcpFlows())
                .gauge("espresso_udp_flows", "Open UDP flows.", s.udpFlows())
                .counter("espresso_datagrams_total", "Datagrams received on either port.", s.datagrams())
                .counter("espresso_ike_messages_total", "IKE messages handed to the responder.", s.ikeMessages())
                .counter("espresso_ike_dropped_total", "IKE messages the responder dropped.", s.ikeDropped())
                .counter("espresso_ike_sas_established_total", "IKE SAs authenticated.", s.ikeSasEstablished())
                .counter("espresso_ike_rekeys_total", "IKE and Child SA rekeys.", s.rekeys())
                .counter("espresso_ike_rekeys_refused_total",
                        "CREATE_CHILD_SA requests refused because their device was rekeying too often.",
                        s.rekeysRefused())
                .counter("espresso_ike_cookies_sent_total", "COOKIE challenges sent under load.", s.cookiesSent())
                .counter("espresso_ike_half_open_evicted_total",
                        "Half-open IKE SAs evicted to make room when every slot was taken.", s.halfOpenEvicted())
                .counter("espresso_ike_half_open_refused_total",
                        "IKE_SA_INIT requests refused: every half-open slot was taken by IKE SAs too young to evict.",
                        s.halfOpenRefused())
                .counter("espresso_ike_key_exchange_ceiling_refused_total",
                        "IKE_SA_INIT requests refused: every key exchange allowed that second was spent.",
                        s.keyExchangeCeilingRefused())
                .counter("espresso_ike_unknown_spi_notifies_total",
                        "INVALID_IKE_SPI and INVALID_SPI hints sent for SAs Espresso doesn't know.",
                        s.unknownSpiNotifies())
                .counter("espresso_esp_packets_total", "UDP-encapsulated ESP packets received.", s.espPackets())
                .counter("espresso_esp_auth_failures_total", "ESP packets that failed authentication.",
                        s.espAuthFailures())
                .counter("espresso_esp_replays_total", "ESP packets rejected by the replay window.", s.espReplays())
                .counter("espresso_esp_unknown_spi_total", "ESP packets for an unknown SPI.", s.espDropped())
                .counter("espresso_esp_outside_selectors_total",
                        "ESP packets to a destination outside the tunnel's routes.", s.espOutsideSelectors())
                .counter("espresso_nat_keepalives_total", "NAT-keepalives received.", s.natKeepalives())
                .counter("espresso_malformed_datagrams_total",
                        "Datagrams too short, ESP too large, or of no known kind.", s.malformed())
                .counter("espresso_send_dropped_total", "Packets not sent: no SA, or the socket was backed up.",
                        s.sendDropped())
                .counter("espresso_crypto_dropped_total", "Packets dropped because a crypto thread was behind.",
                        s.cryptoDropped())
                .counter("espresso_tcp_flows_opened_total", "TCP flows opened.", s.tcpFlowsOpened())
                .counter("espresso_udp_flows_opened_total", "UDP flows opened.", s.udpFlowsOpened())
                .counter("espresso_net_refused_total", "Client packets the network stack refused.", s.netRefused());
        final String authFailures = "espresso_ike_auth_failures_total";
        final long knownAuthFailures = s.ikeAuthFailures() - unknownAuthFailures;
        out.metric(authFailures, COUNTER, "Failed IKE_AUTH, by whether the identity is known.")
                .sample(authFailures, ImmutableMap.of("identity", "unknown"), unknownAuthFailures)
                .sample(authFailures, ImmutableMap.of("identity", "known"), knownAuthFailures);
    }

    private static void clients(
            final PrometheusText out,
            final List<Activity.ClientSnapshot> clients,
            final Set<String> connected) {
        out.metric("espresso_client_connected", GAUGE, "Whether the client is connected right now.");
        clients.forEach(c -> out.sample("espresso_client_connected", label(c), connected.contains(c.id()) ? 1 : 0));
        perClient(out, clients, "espresso_client_received_bytes_total", "Inner bytes received from the client.",
                Activity.ClientSnapshot::bytesReceived);
        perClient(out, clients, "espresso_client_sent_bytes_total", "Inner bytes sent to the client.",
                Activity.ClientSnapshot::bytesSent);
        perClient(out, clients, "espresso_client_received_packets_total", "Packets received from the client.",
                Activity.ClientSnapshot::packetsReceived);
        perClient(out, clients, "espresso_client_sent_packets_total", "Packets sent to the client.",
                Activity.ClientSnapshot::packetsSent);
        perClient(out, clients, "espresso_client_connections_total", "Successful connections.",
                Activity.ClientSnapshot::connections);
        perClient(out, clients, "espresso_client_auth_failures_total", "Failed authentications with its identity.",
                Activity.ClientSnapshot::authFailures);
        final String roundTrip = "espresso_client_round_trip_seconds";
        out.metric(roundTrip, GAUGE, "The lowest TCP round trip to the client over the last "
                + RECENT_LATENCY_MINUTES + " minutes; absent if it sent no TCP traffic then.");

        clients.forEach(c -> c.latency().recent(RECENT_LATENCY_MINUTES)
                .ifPresent(micros -> out.sample(roundTrip, label(c), micros / MICROS_PER_SECOND)));
        final String internet = "espresso_client_internet_round_trip_seconds";
        out.metric(internet, GAUGE, "The quickest TCP connect to a server for the client over the last "
                + RECENT_LATENCY_MINUTES + " minutes: a round trip to the internet; absent if it opened none then.");
        clients.forEach(c -> c.internetLatency().recent(RECENT_LATENCY_MINUTES)
                .ifPresent(micros -> out.sample(internet, label(c), micros / MICROS_PER_SECOND)));
        perClient(out, clients, "espresso_client_tcp_segments_sent_total",
                "TCP data segments sent to the client, retransmissions included.",
                c -> c.segments().totals().get(Activity.SEGMENTS));
        perClient(out, clients, "espresso_client_tcp_segments_retransmitted_total",
                "TCP data segments sent to the client again because it didn't acknowledge them.",
                c -> c.segments().totals().get(Activity.RETRANSMITTED));

        final String open = "espresso_client_tcp_connections";
        out.metric(open, GAUGE, "The client's TCP connections open right now.");
        clients.forEach(c -> {
            final GaugeHistory.Snapshot connectionsOpen = c.connectionsOpen();
            out.sample(open, label(c), connectionsOpen.current());
        });
        perClient(out, clients, "espresso_client_tcp_connections_opened_total", "TCP connections the client opened.",
                c -> c.connectionsOpened().totals().get(0));

        final String mix = "espresso_client_protocol_bytes_total";
        out.metric(mix, COUNTER, "Inner bytes to and from the client, by protocol (QUIC is UDP to port 443).");
        clients.forEach(c -> {
            final List<Long> totals = c.mix().totals();
            for (final Protocol protocol : Protocol.values()) {
                final String name = protocol.name().toLowerCase(Locale.US);
                out.sample(mix, ImmutableMap.of(CLIENT, c.id(), "protocol", name), totals.get(protocol.ordinal()));
            }
        });
    }

    private static void perClient(
            final PrometheusText out,
            final List<Activity.ClientSnapshot> clients,
            final String name,
            final String help,
            final ToLongFunction<Activity.ClientSnapshot> value) {
        out.metric(name, COUNTER, help);
        clients.forEach(c -> out.sample(name, label(c), value.applyAsLong(c)));
    }

    private static Map<String, String> label(
            final Activity.ClientSnapshot client) {
        return ImmutableMap.of(CLIENT, client.id());
    }

    private static Set<String> connected(
            final List<SaView> sas) {
        return sas.stream()
                .filter(sa -> "ESTABLISHED".equals(sa.state()) && sa.identity() != null)
                .map(SaView::identity)
                .collect(ImmutableSet.toImmutableSet());
    }

    private static void jvm(
            final PrometheusText out) {
        out.gauge("process_start_time_seconds", "When the JVM started, in seconds since the epoch.",
                ManagementFactory.getRuntimeMXBean().getStartTime() / MILLIS_PER_SECOND);
        final OperatingSystemMXBean os = ManagementFactory.getOperatingSystemMXBean();
        if (os instanceof com.sun.management.OperatingSystemMXBean sun) {
            out.counter("process_cpu_seconds_total", "CPU time the JVM has used.",
                    sun.getProcessCpuTime() / NANOS_PER_SECOND);
        }

        final MemoryMXBean memory = ManagementFactory.getMemoryMXBean();
        final MemoryUsage heap = memory.getHeapMemoryUsage();
        final MemoryUsage nonHeap = memory.getNonHeapMemoryUsage();
        final Map<String, String> heapArea = ImmutableMap.of("area", "heap");
        final Map<String, String> nonHeapArea = ImmutableMap.of("area", "nonheap");
        out.metric("jvm_memory_used_bytes", GAUGE, "Memory in use.")
                .sample("jvm_memory_used_bytes", heapArea, heap.getUsed())
                .sample("jvm_memory_used_bytes", nonHeapArea, nonHeap.getUsed());
        out.metric("jvm_memory_committed_bytes", GAUGE, "Memory the JVM has reserved from the OS.")
                .sample("jvm_memory_committed_bytes", heapArea, heap.getCommitted())
                .sample("jvm_memory_committed_bytes", nonHeapArea, nonHeap.getCommitted());
        out.gauge("jvm_memory_max_bytes", "The most heap the JVM may use.", heap.getMax());
        out.gauge("jvm_threads_current", "Live threads.", ManagementFactory.getThreadMXBean().getThreadCount());
        final List<GarbageCollectorMXBean> collectors = ManagementFactory.getGarbageCollectorMXBeans();
        out.metric("jvm_gc_collections_total", COUNTER, "Garbage collections, by collector.");
        collectors.forEach(gc -> out.sample("jvm_gc_collections_total", ImmutableMap.of("gc", gc.getName()),
                Math.max(0L, gc.getCollectionCount())));

        out.metric("jvm_gc_collection_seconds_total", COUNTER, "Time spent in garbage collection, by collector.");
        collectors.forEach(gc -> out.sample("jvm_gc_collection_seconds_total", ImmutableMap.of("gc", gc.getName()),
                Math.max(0L, gc.getCollectionTime()) / MILLIS_PER_SECOND));
    }

}
