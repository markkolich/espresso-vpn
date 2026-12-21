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

import javax.annotation.Nullable;
import java.time.Instant;
import java.util.List;

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * One IKE SA, for the admin API.
 *
 * <p>{@code identity}: the client identity, once authenticated. {@code peer}: the client's
 * current address. {@code virtualIp}: the client's tunnel address. {@code state}: the SA state.
 * {@code suite}: the negotiated IKE algorithms. {@code mobike}: whether MOBIKE was negotiated.
 * {@code postQuantum}: whether a post-quantum preshared key (RFC 8784) is mixed into its keys.
 * {@code created}: when the SA was created. {@code idleSeconds}: seconds since the client was
 * last heard from. {@code children}: the Child SAs.
 */
public record SaView(
        @Nullable String identity,
        String peer,
        @Nullable String virtualIp,
        @Nullable String state,
        String suite,
        boolean mobike,
        boolean postQuantum,
        Instant created,
        long idleSeconds,
        List<Child> children) {

    public SaView {
        checkNotNull(peer, "Peer cannot be null.");
        checkNotNull(suite, "Suite cannot be null.");
        checkNotNull(created, "Created cannot be null.");
        checkNotNull(children, "Children cannot be null.");
    }

    /**
     * One Child SA.
     *
     * <p>{@code inboundSpi}: our SPI. {@code outboundSpi}: the client's SPI. {@code suite}: the
     * negotiated ESP algorithms. {@code retired}: whether a rekey has replaced it.
     * {@code packetsIn}: packets received. {@code bytesIn}: inner bytes received.
     * {@code packetsOut}: packets sent. {@code bytesOut}: inner bytes sent.
     */
    public record Child(
            String inboundSpi,
            String outboundSpi,
            String suite,
            boolean retired,
            long packetsIn,
            long bytesIn,
            long packetsOut,
            long bytesOut) {

        public Child {
            checkNotNull(inboundSpi, "Inbound SPI cannot be null.");
            checkNotNull(outboundSpi, "Outbound SPI cannot be null.");
            checkNotNull(suite, "Suite cannot be null.");
        }

    }

}
