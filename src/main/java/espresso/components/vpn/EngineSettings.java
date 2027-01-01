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

package espresso.components.vpn;

import com.google.common.collect.ImmutableList;
import espresso.components.clients.ClientsConfig;
import espresso.components.ike.IkeConfig;
import espresso.components.network.NetworkConfig;
import espresso.engine.ike.sa.IkeSettings;
import espresso.engine.net.Cidr;
import espresso.engine.net.NetStack;
import espresso.engine.net.NetStackSettings;
import espresso.exceptions.EspressoException;
import espresso.util.AdminAddress;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.function.Predicate;

/**
 * The engine's settings, from Espresso's configuration: the network stack's and the IKE
 * responder's.
 */
final class EngineSettings {

    private static final Logger LOG = LoggerFactory.getLogger(EngineSettings.class);

    private EngineSettings() {
    }

    /**
     * The network stack's settings.
     */
    /* package */ static NetStackSettings netStack(
            final NetworkConfig networkConfig) {
        final long tcpIdleMillis = networkConfig.getTcpIdleTimeout().toMillis();
        final long udpIdleMillis = networkConfig.getUdpIdleTimeout().toMillis();
        final long dnsIdleMillis = networkConfig.getDnsIdleTimeout().toMillis();

        return new NetStackSettings(
                networkConfig.getPool(),
                networkConfig.getDnsUpstream(),
                networkConfig.getTcpMss(),
                networkConfig.getMaxFlowsPerClient(),
                networkConfig.getMaxTcpFlows(),
                networkConfig.getMaxTcpFlowsShare(),
                (int) networkConfig.getConnectTimeout().toMillis(),
                tcpIdleMillis,
                udpIdleMillis,
                dnsIdleMillis,
                networkConfig.getMaxBufferedBytes(),
                networkConfig.getMaxBufferedBytesPerDevice(),
                networkConfig.isDnsClientSubnet(),
                networkConfig.isAdminEnabled() ? AdminAddress::get : null,
                networkConfig.getForwards());
    }

    /**
     * Checks that every device a forward is for is a configured client, and logs each forward.
     */
    /* package */ static void checkForwards(
            final NetworkConfig networkConfig,
            final ClientsConfig clientsConfig) {
        for (final NetStack.Forward forward : networkConfig.getForwards()) {
            for (final String client : forward.clients()) {
                if (clientsConfig.find(client).isEmpty()) {
                    throw new EspressoException("'espresso.network.forwards' port " + forward.port() + " is for '"
                            + client + "', which isn't in espresso.clients");
                }
            }

            LOG.info("Forwarding the gateway's TCP port {} to {}:{}{}", forward.port(),
                    forward.target().getAddress().getHostAddress(), forward.target().getPort(),
                    forward.clients().isEmpty() ? " for every device" : " for " + String.join(", ", forward.clients()));
        }
    }

    /**
     * The IKE responder's settings, with {@code gateway} as the clients' DNS server and
     * {@code disabled} telling which clients are disabled.
     */
    /* package */ static IkeSettings ikeSettings(
            final IkeConfig ikeConfig,
            final NetworkConfig networkConfig,
            final ClientsConfig clientsConfig,
            final int gateway,
            final Predicate<String> disabled) {
        final long halfOpenTimeoutMillis = ikeConfig.getHalfOpenTimeout().toMillis();
        final long idleTimeoutMillis = ikeConfig.getIdleTimeout().toMillis();

        return new IkeSettings(
                ikeConfig.getServerId(),
                id -> clientsConfig.find(id).map(c -> c.psk().getBytes(StandardCharsets.UTF_8)),
                ikeConfig.isMobike(),
                ikeConfig.getHalfOpenLimit(),
                halfOpenTimeoutMillis,
                idleTimeoutMillis,
                gateway,
                ikeConfig.getCookieThreshold(),
                ikeConfig.getHalfOpenPerAddress(),
                tunnelRoutes(networkConfig),
                id -> clientsConfig.find(id).flatMap(c -> c.ppkBytes()
                        .map(key -> new IkeSettings.Ppk(key, c.ppkRequired()))),
                clientsConfig.getClients().stream().anyMatch(c -> c.ppk() != null),
                ikeConfig.getKeyExchangeRate(),
                ikeConfig.getKeyExchangeRatePerAddress(),
                disabled);
    }

    /**
     * The configured routes plus the pool, unless a route already covers it: clients reach the
     * gateway (ping and DNS) through the tunnel even when it is split.
     */
    private static List<Cidr> tunnelRoutes(
            final NetworkConfig networkConfig) {
        final List<Cidr> routes = networkConfig.getRoutes();
        final Cidr pool = networkConfig.getPool();
        final List<Cidr> withPool = ImmutableList.<Cidr>builder()
                .addAll(routes)
                .add(pool)
                .build();
        final boolean covered = routes.stream().anyMatch(route -> route.covers(pool));
        final List<Cidr> tunnelRoutes = covered ? routes : withPool;
        LOG.info("Clients send {} through the tunnel", tunnelRoutes);

        return tunnelRoutes;
    }

}
