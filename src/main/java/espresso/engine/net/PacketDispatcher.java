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

package espresso.engine.net;

import com.google.common.collect.Maps;
import espresso.util.Logs;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.util.Map;
import java.util.function.IntFunction;

/**
 * Handles the IPv4 packets clients send a {@link NetStack}: a new TCP connection or UDP exchange
 * gets a flow if {@link Destinations} has somewhere for it to go and the device is under its
 * flow limit, later packets go to their flow, the gateway answers ping, and everything else is
 * counted and reported to the device's meter as refused. Confined to the event loop.
 */
final class PacketDispatcher {

    private static final Logger LOG = LoggerFactory.getLogger(PacketDispatcher.class);

    private static final long MILLIS_PER_SECOND = 1_000L;
    private static final long FLOW_LIMIT_LOG_INTERVAL_MILLIS = 60_000L;
    private static final int ICMP_ECHO_REPLY = 0;
    private static final int ICMP_ECHO_REQUEST = 8;
    private static final int ICMP_HEADER_LENGTH = 8;
    private static final int UDP_HEADER_LENGTH = 8;
    private static final int PROTOCOL_IGMP = 2;
    private static final int PROTOCOL_GRE = 47;
    private static final int PROTOCOL_ESP = 50;
    private static final String TOO_MANY_FLOWS = "too many open flows (network.max-flows-per-client,"
            + " max-tcp-flows or max-tcp-flows-share)";

    private final NetStackSettings settings_;
    private final FlowManager flows_;
    private final Destinations destinations_;
    private final Hostnames hostnames_;
    private final NetStack.Meters meters_;
    private final IntFunction<String> identities_;
    private final NetStackStats stats_;
    // When each device at its flow limit was last logged, and how many it had refused since: a
    // device at the limit can send thousands of refused packets a second.
    private final Map<String, FlowLimitLog> flowLimitLogged_;

    /* package */ PacketDispatcher(
            final NetStackSettings settings,
            final FlowManager flows,
            final Destinations destinations,
            final Hostnames hostnames,
            final NetStack.Meters meters,
            final IntFunction<String> identities,
            final NetStackStats stats) {
        flowLimitLogged_ = Maps.newHashMap();

        settings_ = settings;
        flows_ = flows;
        destinations_ = destinations;
        hostnames_ = hostnames;
        meters_ = meters;
        identities_ = identities;
        stats_ = stats;
    }

    /**
     * Handles an IPv4 packet from a client. The caller has checked that its source address is
     * the client's virtual IP.
     */
    /* package */ void onPacket(
            final int clientIp,
            final byte[] packet) {
        stats_.countPacketFromClient();
        final Ipv4.Header ip = Ipv4.parseHeader(packet);
        if (ip == null) {
            refuse(clientIp, "IP", 0, -1, "malformed IPv4 header");
            return;
        }

        if (ip.source() != clientIp) {
            refuse(clientIp, protocolName(ip.protocol()), ip.destination(), -1,
                    "its source isn't the device's VPN address");
            return;
        }

        if (ip.fragment()) {
            refuse(clientIp, protocolName(ip.protocol()), ip.destination(), -1,
                    "an IP fragment: fragments aren't reassembled");
            return;
        }

        switch (ip.protocol()) {
            case Ipv4.PROTOCOL_TCP -> onTcp(packet, ip);
            case Ipv4.PROTOCOL_UDP -> onUdp(packet, ip);
            case Ipv4.PROTOCOL_ICMP -> onIcmp(packet, ip);
            default -> refuse(clientIp, protocolName(ip.protocol()), ip.destination(), -1,
                    "only TCP, UDP and ping are relayed");
        }
    }

    private void onTcp(
            final byte[] packet,
            final Ipv4.Header ip) {
        final TcpSegment segment = TcpSegment.parse(packet, ip);
        if (segment == null) {
            refuse(ip.source(), "TCP", ip.destination(), -1, "malformed TCP segment");
            return;
        }

        final FlowKey key = new FlowKey(ip.source(), segment.sourcePort(), ip.destination(),
                segment.destinationPort());
        final TcpFlow existing = flows_.getTcpFlow(key);
        if (existing != null) {
            existing.onSegment(segment);
            return;
        }

        if (!segment.has(TcpSegment.SYN) || segment.has(TcpSegment.ACK)) {
            // Nothing knows this connection: reset it (RFC 9293 3.10.7.1), unless it is a reset.
            if (!segment.has(TcpSegment.RST)) {
                sendReset(key, segment);
            }

            return;
        }

        final InetSocketAddress upstream = destinations_.upstreamFor(key.clientIp(), key.remoteIp(), key.remotePort(),
                true);
        final BufferBudget.Device device = deviceOf(key.clientIp());
        if (upstream == null || !reserveFlow(device, key.clientIp(), BufferBudget.FlowKind.TCP)) {
            if (upstream == null) {
                destinations_.countForwardRefused(key.remoteIp(), key.remotePort());
            }

            refuse(key.clientIp(), "TCP", key.remoteIp(), key.remotePort(), upstream == null
                    ? destinations_.refusalReason(key.remoteIp(), key.remotePort(), true) : TOO_MANY_FLOWS);
            sendReset(key, segment);
            return;
        }

        final TcpFlow flow = new TcpFlow(flows_, key, device, upstream, segment, meters_.forClient(key.clientIp()),
                destinations_.isInternet(key.remoteIp()));
        flows_.openTcp(key, flow);
    }

    private void sendReset(
            final FlowKey key,
            final TcpSegment segment) {
        final int payload = segment.payload().length
                + (segment.has(TcpSegment.SYN) ? 1 : 0) + (segment.has(TcpSegment.FIN) ? 1 : 0);
        // RFC 9293 3.10.7.1: answer an ACK with a bare RST at its ack number; anything else with
        // RST|ACK acknowledging it.
        final boolean ack = segment.has(TcpSegment.ACK);
        final int seq = ack ? segment.acknowledgment() : 0;
        final int ackNumber = ack ? 0 : segment.sequence() + payload;
        final int flags = ack ? TcpSegment.RST : TcpSegment.RST | TcpSegment.ACK;
        final TcpSegment.Template toClient = new TcpSegment.Template(key.remoteIp(), key.remotePort(), key.clientIp(),
                key.clientPort(), -1, -1);
        final byte[] reset = TcpSegment.build(toClient, seq, ackNumber, flags, 0, new byte[0], flows_.nextIpId());
        flows_.toClient(key.clientIp(), reset);
    }

    private void onUdp(
            final byte[] packet,
            final Ipv4.Header ip) {
        if (ip.payloadLength() < UDP_HEADER_LENGTH) {
            refuse(ip.source(), "UDP", ip.destination(), -1, "malformed UDP header");
            return;
        }

        final ByteBuffer buffer = ByteBuffer.wrap(packet, ip.headerLength(), ip.payloadLength());
        final int sourcePort = Short.toUnsignedInt(buffer.getShort());
        final int destinationPort = Short.toUnsignedInt(buffer.getShort());
        final int length = Short.toUnsignedInt(buffer.getShort());
        if (length < UDP_HEADER_LENGTH || length > ip.payloadLength()) {
            refuse(ip.source(), "UDP", ip.destination(), destinationPort, "malformed UDP length");
            return;
        }

        final byte[] payload = new byte[length - UDP_HEADER_LENGTH];
        System.arraycopy(packet, ip.headerLength() + UDP_HEADER_LENGTH, payload, 0, payload.length);

        final FlowKey key = new FlowKey(ip.source(), sourcePort, ip.destination(), destinationPort);
        UdpFlow flow = flows_.getUdpFlow(key);
        if (flow == null) {
            final InetSocketAddress upstream = destinations_.upstreamFor(key.clientIp(), key.remoteIp(),
                    key.remotePort(), false);
            final BufferBudget.Device device = deviceOf(key.clientIp());
            final boolean dns = destinationPort == Destinations.DNS_PORT;
            final boolean gatewayDns = dns && key.remoteIp() == destinations_.getGateway();
            final BufferBudget.FlowKind kind = gatewayDns ? BufferBudget.FlowKind.DNS : BufferBudget.FlowKind.UDP;
            if (upstream == null || !reserveFlow(device, key.clientIp(), kind)) {
                refuse(key.clientIp(), "UDP", key.remoteIp(), key.remotePort(), upstream == null
                        ? destinations_.refusalReason(key.remoteIp(), key.remotePort(), false) : TOO_MANY_FLOWS);
                return;
            }

            final long idle = dns ? settings_.dnsIdleTimeoutMillis() : settings_.udpIdleTimeoutMillis();
            // Only DNS to the gateway is named, never DNS to a resolver of the device's own choosing.
            final boolean clientSubnet = settings_.dnsClientSubnet() && gatewayDns;
            flow = new UdpFlow(flows_, key, device, kind, upstream, idle, clientSubnet);
            flows_.openUdp(key, flow);
        }

        flow.send(payload);
    }

    private void onIcmp(
            final byte[] packet,
            final Ipv4.Header ip) {
        final int offset = ip.headerLength();
        if (ip.payloadLength() < ICMP_HEADER_LENGTH) {
            refuse(ip.source(), "ICMP", ip.destination(), -1, "malformed ICMP header");
            return;
        }

        final int type = Byte.toUnsignedInt(packet[offset]);
        final int gateway = destinations_.getGateway();
        if (ip.destination() != gateway || type != ICMP_ECHO_REQUEST) {
            // Only the gateway answers ping: a userspace stack cannot send ICMP elsewhere.
            refuse(ip.source(), "ICMP", ip.destination(), -1, type != ICMP_ECHO_REQUEST
                    ? "ICMP type " + type + ": only ping is answered" : "only the gateway answers ping");
            return;
        }

        final byte[] reply = new byte[ip.payloadLength()];
        System.arraycopy(packet, offset, reply, 0, reply.length);
        reply[0] = (byte) ICMP_ECHO_REPLY;
        reply[2] = 0;
        reply[3] = 0;
        final int checksum = Ipv4.checksum(reply, 0, reply.length, 0);
        reply[2] = (byte) (checksum >>> 8);
        reply[3] = (byte) checksum;

        flows_.toClient(ip.source(), Ipv4.build(Ipv4.PROTOCOL_ICMP, gateway, ip.source(), flows_.nextIpId(), reply));
    }

    /**
     * Counts a refused packet, and tells the client's meter why.
     */
    private void refuse(
            final int clientIp,
            final String protocol,
            final int destination,
            final int port,
            final String reason) {
        stats_.countRefused();
        meters_.forClient(clientIp).refused(new NetStack.Refusal(protocol, destination, port,
                hostnames_.lookup(clientIp, destination), reason));
    }

    private static String protocolName(
            final int protocol) {
        return switch (protocol) {
            case Ipv4.PROTOCOL_ICMP -> "ICMP";
            case Ipv4.PROTOCOL_TCP -> "TCP";
            case Ipv4.PROTOCOL_UDP -> "UDP";
            case PROTOCOL_IGMP -> "IGMP";
            case PROTOCOL_GRE -> "GRE";
            case PROTOCOL_ESP -> "ESP";
            default -> "IP protocol " + protocol;
        };
    }

    /**
     * The device a virtual IP belongs to, whose limits its flows count against: its identity, so
     * a device's IKE SAs (up to 4, each with its own virtual IP) share one set of limits. An
     * address with no identity counts as a device of its own.
     */
    private BufferBudget.Device deviceOf(
            final int clientIp) {
        final String identity = identities_.apply(clientIp);
        return flows_.getBufferBudget().device(identity != null ? identity : "[" + Ipv4.format(clientIp) + "]");
    }

    private boolean reserveFlow(
            final BufferBudget.Device device,
            final int clientIp,
            final BufferBudget.FlowKind kind) {
        if (!flows_.getBufferBudget().openFlow(device, kind)) {
            logFlowLimit(device, clientIp);
            return false;
        }

        return true;
    }

    /**
     * Logs that a device is at its flow limit at most once a minute, with how many flows it had
     * refused since: each refusal is also counted with its reason (see {@link #refuse}).
     */
    private void logFlowLimit(
            final BufferBudget.Device device,
            final int clientIp) {
        final long now = flows_.now();
        final FlowLimitLog last = flowLimitLogged_.get(device.getName());
        if (last != null && now - last.loggedAt() < FLOW_LIMIT_LOG_INTERVAL_MILLIS) {
            flowLimitLogged_.put(device.getName(), new FlowLimitLog(last.loggedAt(), last.refusedSince() + 1));
            return;
        }

        if (last == null) {
            LOG.warn("{} ({}) has {} open flows ({} TCP), every device {} TCP; refusing more",
                    Logs.safe(device.getName()), Ipv4.format(clientIp), device.getFlows(), device.getTcpFlows(),
                    flows_.getBufferBudget().getTcpFlows());
        } else {
            LOG.warn("{} ({}) has {} open flows ({} TCP), every device {} TCP; refusing more"
                    + " ({} refused in the last {}s)",
                    Logs.safe(device.getName()), Ipv4.format(clientIp), device.getFlows(), device.getTcpFlows(),
                    flows_.getBufferBudget().getTcpFlows(), last.refusedSince(),
                    (now - last.loggedAt()) / MILLIS_PER_SECOND);
        }

        // Entries past the interval would log anew anyway: drop them, so the map holds only
        // devices at their limit this minute.
        flowLimitLogged_.values().removeIf(log -> now - log.loggedAt() >= FLOW_LIMIT_LOG_INTERVAL_MILLIS);
        flowLimitLogged_.put(device.getName(), new FlowLimitLog(now, 0));
    }

    /**
     * When a client at its flow limit was last logged, and how many flows it refused since.
     */
    private record FlowLimitLog(
            long loggedAt,
            int refusedSince) {

    }

}
