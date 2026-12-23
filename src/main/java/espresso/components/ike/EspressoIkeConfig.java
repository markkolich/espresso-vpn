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

package espresso.components.ike;

import com.google.common.net.HostAndPort;
import com.typesafe.config.Config;
import curacao.annotations.Component;
import curacao.annotations.Injectable;
import espresso.components.config.EspressoConfig;
import espresso.engine.ike.sa.KeyExchangeLimiter;
import espresso.engine.ike.sa.SaRegistry;
import espresso.exceptions.EspressoException;
import org.apache.commons.lang3.StringUtils;

import java.net.InetSocketAddress;
import java.time.Duration;

/**
 * Reads {@code espresso.ike} and validates it at startup, so a typo in a bind address fails
 * fast with a readable message instead of surfacing later as a client that cannot connect.
 */
@Component
public final class EspressoIkeConfig implements IkeConfig {

    /**
     * The largest UDP payload over IPv4: 65,535 minus the 8 byte UDP and 20 byte IP headers.
     */
    private static final int MAX_UDP_PAYLOAD = 65_507;

    private final InetSocketAddress bindAddress_;
    private final InetSocketAddress natTraversalBindAddress_;
    private final int maxDatagramSize_;
    private final String serverId_;
    private final boolean mobike_;
    private final int halfOpenLimit_;
    private final Duration halfOpenTimeout_;
    private final Duration idleTimeout_;
    private final int cookieThreshold_;
    private final int halfOpenPerAddress_;
    private final int keyExchangeRate_;
    private final int keyExchangeRatePerAddress_;

    @Injectable
    public EspressoIkeConfig(
            final EspressoConfig espressoConfig) {
        final Config config = espressoConfig.getEspressoConfig().getConfig(IKE_CONFIG_PATH);

        bindAddress_ = toSocketAddress(BIND_PROP, config.getString(BIND_PROP));
        natTraversalBindAddress_ = toSocketAddress(NAT_T_BIND_PROP, config.getString(NAT_T_BIND_PROP));
        maxDatagramSize_ = Math.min(config.getInt(MAX_DATAGRAM_SIZE_PROP), MAX_UDP_PAYLOAD);
        serverId_ = config.getString(SERVER_ID_PROP);
        if (StringUtils.isBlank(serverId_)) {
            throw new EspressoException("'espresso.ike.server-id' must be set to the server's DNS name");
        }

        mobike_ = config.getBoolean(MOBIKE_PROP);
        halfOpenLimit_ = config.getInt(HALF_OPEN_LIMIT_PROP);
        halfOpenTimeout_ = config.getDuration(HALF_OPEN_TIMEOUT_PROP);
        idleTimeout_ = config.getDuration(IDLE_TIMEOUT_PROP);
        cookieThreshold_ = config.getInt(COOKIE_THRESHOLD_PROP);
        halfOpenPerAddress_ = config.getInt(HALF_OPEN_PER_ADDRESS_PROP);
        if (halfOpenPerAddress_ < 1) {
            throw new EspressoException("'espresso.ike.half-open-per-address' must be at least 1");
        }

        keyExchangeRate_ = config.getInt(KEY_EXCHANGE_RATE_PROP);
        keyExchangeRatePerAddress_ = config.getInt(KEY_EXCHANGE_RATE_PER_ADDRESS_PROP);
        if (keyExchangeRate_ < 1 || keyExchangeRatePerAddress_ < 1) {
            throw new EspressoException("'espresso.ike.key-exchange-rate' and 'key-exchange-rate-per-address' must be"
                    + " at least 1");
        }

        checkHalfOpenLimit(halfOpenLimit_, keyExchangeRate_);
    }

    /**
     * Refuses a half-open limit that the key exchanges allowed while an IKE SA is too young to
     * evict could fill: then a flood at the ceiling keeps every slot young, and each new client is
     * refused for as long as it lasts.
     */
    /* package */ static void checkHalfOpenLimit(
            final int halfOpenLimit,
            final int keyExchangeRate) {
        final long young = KeyExchangeLimiter.mostWithin(keyExchangeRate, SaRegistry.MIN_EVICTION_AGE_MILLIS);
        if (halfOpenLimit <= young) {
            throw new EspressoException("'espresso.ike.half-open-limit' must be more than " + young
                    + " with this 'key-exchange-rate'");
        }
    }

    /* package */ static InetSocketAddress toSocketAddress(
            final String prop,
            final String value) {
        try {
            final HostAndPort hostAndPort = HostAndPort.fromString(value);
            if (!hostAndPort.hasPort()) {
                throw new EspressoException("'" + prop + "' needs a port, as host:port: " + value);
            }

            return new InetSocketAddress(hostAndPort.getHost(), hostAndPort.getPort());
        } catch (final IllegalArgumentException e) {
            throw new EspressoException("'" + prop + "' is not a valid host:port: " + value, e);
        }
    }

    @Override
    public InetSocketAddress getBindAddress() {
        return bindAddress_;
    }

    @Override
    public InetSocketAddress getNatTraversalBindAddress() {
        return natTraversalBindAddress_;
    }

    @Override
    public int getMaxDatagramSize() {
        return maxDatagramSize_;
    }

    @Override
    public String getServerId() {
        return serverId_;
    }

    @Override
    public boolean isMobike() {
        return mobike_;
    }

    @Override
    public int getHalfOpenLimit() {
        return halfOpenLimit_;
    }

    @Override
    public Duration getHalfOpenTimeout() {
        return halfOpenTimeout_;
    }

    @Override
    public Duration getIdleTimeout() {
        return idleTimeout_;
    }

    @Override
    public int getCookieThreshold() {
        return cookieThreshold_;
    }

    @Override
    public int getHalfOpenPerAddress() {
        return halfOpenPerAddress_;
    }

    @Override
    public int getKeyExchangeRate() {
        return keyExchangeRate_;
    }

    @Override
    public int getKeyExchangeRatePerAddress() {
        return keyExchangeRatePerAddress_;
    }

}
