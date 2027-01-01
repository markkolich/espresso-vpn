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

import javax.annotation.Nullable;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.function.Supplier;

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * The {@link NetStack}'s settings.
 *
 * <p>{@code pool}: the client address pool, whose first host address is the gateway.
 * {@code dnsUpstream}: where DNS sent to the gateway is forwarded. {@code mss}: the TCP MSS
 * advertised to clients; sized so segments fit the tunnel MTU. {@code maxFlowsPerClient}: the
 * most TCP plus UDP flows one device may have open, across all of its virtual IPs.
 * {@code maxTcpFlows}: the most TCP flows every device together may have open.
 * {@code maxTcpFlowsShare}: how much of them one device may use when no other has any open.
 * {@code connectTimeoutMillis}: how long an upstream TCP connect may take.
 * {@code tcpIdleTimeoutMillis}: how long an established TCP flow may be idle.
 * {@code udpIdleTimeoutMillis}: how long a UDP flow may be idle, and 5 times this if only its
 * server sends. {@code dnsIdleTimeoutMillis}: the same for a flow to port 53.
 * {@code maxBufferedBytes}: the most TCP data held for all clients together, both directions.
 * {@code maxBufferedBytesPerDevice}: the most TCP data held for one device, both directions.
 * {@code dnsClientSubnet}: whether DNS to the gateway names its device, by VPN address, in an
 * EDNS Client Subnet option (RFC 7871), so a resolver that reads it can tell devices apart.
 * {@code admin}: where the admin API listens, to relay the gateway's port 80 to; null (or
 * returning null, before it has started) to refuse those connections. {@code forwards}: the
 * gateway's other TCP ports, each relayed to a fixed destination.
 */
public record NetStackSettings(
        Cidr pool,
        InetSocketAddress dnsUpstream,
        int mss,
        int maxFlowsPerClient,
        int maxTcpFlows,
        double maxTcpFlowsShare,
        int connectTimeoutMillis,
        long tcpIdleTimeoutMillis,
        long udpIdleTimeoutMillis,
        long dnsIdleTimeoutMillis,
        long maxBufferedBytes,
        long maxBufferedBytesPerDevice,
        boolean dnsClientSubnet,
        @Nullable Supplier<InetSocketAddress> admin,
        List<NetStack.Forward> forwards) {

    public NetStackSettings {
        checkNotNull(pool, "Pool cannot be null.");
        checkNotNull(dnsUpstream, "DNS upstream cannot be null.");
        checkNotNull(forwards, "Forwards cannot be null.");
    }

}
