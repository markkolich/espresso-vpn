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

import espresso.engine.net.Cidr;
import espresso.engine.net.NetStack;

import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.List;

/**
 * Settings for the tunnel's inside: the client address pool, DNS, and the userspace network
 * stack, read from {@code espresso.network}.
 */
public interface NetworkConfig {

    String NETWORK_CONFIG_PATH = "network";

    String POOL_PROP = "pool";
    String DNS_PROP = "dns";
    String TCP_MSS_PROP = "tcp-mss";
    String MAX_FLOWS_PER_CLIENT_PROP = "max-flows-per-client";
    String MAX_TCP_FLOWS_PROP = "max-tcp-flows";
    String MAX_TCP_FLOWS_SHARE_PROP = "max-tcp-flows-share";
    String CONNECT_TIMEOUT_PROP = "connect-timeout";
    String TCP_IDLE_TIMEOUT_PROP = "tcp-idle-timeout";
    String UDP_IDLE_TIMEOUT_PROP = "udp-idle-timeout";
    String DNS_IDLE_TIMEOUT_PROP = "dns-idle-timeout";
    String MAX_BUFFERED_BYTES_PROP = "max-buffered-bytes";
    String MAX_BUFFERED_BYTES_PER_DEVICE_PROP = "max-buffered-bytes-per-device";
    String DNS_CLIENT_SUBNET_PROP = "dns-client-subnet";
    String ROUTES_PROP = "routes";
    String ADMIN_ENABLED_PROP = "admin.enabled";
    String FORWARDS_PROP = "forwards";
    String THREADS_PROP = "threads";
    String TRANSPORT_PROP = "transport";

    /**
     * The virtual address pool. Its first host address is the gateway, which clients use as
     * their DNS server.
     */
    Cidr getPool();

    /**
     * The destinations clients send through the tunnel: {@code 0.0.0.0/0} for everything (a full
     * tunnel), or specific networks (a split tunnel). Excludes the pool, which is always routed.
     */
    List<Cidr> getRoutes();

    /**
     * Whether devices on the VPN reach the admin API and status page at the gateway's port 80,
     * e.g. {@code http://10.77.0.1/espresso/}.
     */
    boolean isAdminEnabled();

    /**
     * The gateway's TCP ports relayed to fixed destinations ({@code espresso.network.forwards}),
     * e.g. {@code 10.77.0.1:8081} to a page on the server's {@code 127.0.0.1:8081}; empty for none.
     */
    List<NetStack.Forward> getForwards();

    /**
     * Threads for the tunnel, in all: 1 runs everything on the event loop; more adds that many
     * minus one threads that encrypt and decrypt ESP, each Child SA pinned to one of them.
     */
    int getThreads();

    /**
     * Whether sockets may use Netty's native epoll transport where it is available (64-bit
     * Linux): {@code transport = "auto"}. False, {@code "nio"}, always uses NIO.
     */
    boolean isNativeTransport();

    /**
     * Where DNS queries sent to the gateway are forwarded.
     */
    InetSocketAddress getDnsUpstream();

    int getTcpMss();

    /**
     * The most TCP plus UDP flows one device may have open, across all of its IKE SAs. An eighth is
     * kept for its TCP and another for its DNS.
     */
    int getMaxFlowsPerClient();

    /**
     * The most TCP flows every device together may have open.
     */
    int getMaxTcpFlows();

    /**
     * How much of {@link #getMaxTcpFlows} one device may use when no other has any open: more than
     * 0, and at most 1 for no sharing.
     */
    double getMaxTcpFlowsShare();

    Duration getConnectTimeout();

    Duration getTcpIdleTimeout();

    Duration getUdpIdleTimeout();

    Duration getDnsIdleTimeout();

    /**
     * The most TCP buffer memory the network stack holds for all clients together, in both directions.
     */
    long getMaxBufferedBytes();

    /**
     * The most TCP buffer memory the network stack holds for one device, in both directions.
     */
    long getMaxBufferedBytesPerDevice();

    /**
     * Whether DNS sent to the gateway names its device, by VPN address, in an EDNS Client Subnet
     * option, for a resolver that reads it to tell the devices apart.
     */
    boolean isDnsClientSubnet();

}
