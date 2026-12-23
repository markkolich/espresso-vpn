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

import java.net.InetSocketAddress;
import java.time.Duration;

/**
 * Settings for the IKE listeners and responder, read from {@code espresso.ike}.
 *
 * <p>There are two UDP listeners:
 * <ul>
 *   <li>{@link #getBindAddress()}: the IKE port (normally 500), where every client sends its
 *   first IKE_SA_INIT request.</li>
 *   <li>{@link #getNatTraversalBindAddress()}: the NAT traversal port (normally 4500, RFC 3948).
 *   Clients move here after IKE_SA_INIT and send both IKE (behind a 4-byte zero "non-ESP
 *   marker") and UDP encapsulated ESP.</li>
 * </ul>
 */
public interface IkeConfig {

    String IKE_CONFIG_PATH = "ike";

    String BIND_PROP = "bind";
    String NAT_T_BIND_PROP = "nat-t-bind";
    String MAX_DATAGRAM_SIZE_PROP = "max-datagram-size";
    String SERVER_ID_PROP = "server-id";
    String MOBIKE_PROP = "mobike";
    String HALF_OPEN_LIMIT_PROP = "half-open-limit";
    String HALF_OPEN_TIMEOUT_PROP = "half-open-timeout";
    String IDLE_TIMEOUT_PROP = "idle-timeout";
    String COOKIE_THRESHOLD_PROP = "cookie-threshold";
    String HALF_OPEN_PER_ADDRESS_PROP = "half-open-per-address";
    String KEY_EXCHANGE_RATE_PROP = "key-exchange-rate";
    String KEY_EXCHANGE_RATE_PER_ADDRESS_PROP = "key-exchange-rate-per-address";

    InetSocketAddress getBindAddress();

    InetSocketAddress getNatTraversalBindAddress();

    int getMaxDatagramSize();

    /**
     * The server's IKE identity (IDr): a DNS name, normally the one clients connect to. It must
     * equal the profile's RemoteIdentifier.
     */
    String getServerId();

    boolean isMobike();

    int getHalfOpenLimit();

    Duration getHalfOpenTimeout();

    Duration getIdleTimeout();

    /**
     * Once this many IKE SAs are half-open, new clients must first echo a COOKIE (RFC 7296 2.6).
     */
    int getCookieThreshold();

    /**
     * The most half-open IKE SAs one source network (a /24 or a /64) may hold, counted separately
     * for requests that answered a COOKIE and ones that did not; past it, the network must answer
     * a COOKIE.
     */
    int getHalfOpenPerAddress();

    /**
     * The most IKE_SA_INIT Diffie-Hellman key exchanges per second before every new client must
     * answer a COOKIE first.
     */
    int getKeyExchangeRate();

    /**
     * The most IKE_SA_INIT key exchanges per second for one source network (a /24 or a /64) that
     * answered a COOKIE.
     */
    int getKeyExchangeRatePerAddress();

}
