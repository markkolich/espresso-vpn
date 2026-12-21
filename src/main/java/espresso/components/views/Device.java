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

package espresso.components.views;

import javax.annotation.Nullable;
import java.util.List;

import static com.google.common.base.Preconditions.checkNotNull;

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
        @Nullable String virtualIp,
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

    public Device {
        checkNotNull(id, "ID cannot be null.");
        checkNotNull(peer, "Peer cannot be null.");
        checkNotNull(connectedFor, "Connected for cannot be null.");
        checkNotNull(downDay, "Down day cannot be null.");
        checkNotNull(upDay, "Up day cannot be null.");
        checkNotNull(downTotal, "Down total cannot be null.");
        checkNotNull(upTotal, "Up total cannot be null.");
        checkNotNull(traffic, "Traffic cannot be null.");
        checkNotNull(latency, "Latency cannot be null.");
        checkNotNull(latencyTypical, "Latency typical cannot be null.");
        checkNotNull(internetLatency, "Internet latency cannot be null.");
        checkNotNull(internetTypical, "Internet typical cannot be null.");
        checkNotNull(retransmitted, "Retransmitted cannot be null.");
        checkNotNull(mix, "Mix cannot be null.");
    }

}
