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

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * One of a device's open connections.
 *
 * <p>{@code id}: a key for the connection that stays the same while it is open, e.g.
 * "tcp-51034-17.253.144.10-443". {@code protocol}: "TCP", "UDP" or "QUIC". {@code style}: its
 * CSS class: tcp, udp or quic. {@code host}: the server's name, or empty if unknown.
 * {@code hostSource}: where the name came from: "TLS" (the connection's own server name) or
 * "DNS" (what the device looked up), or empty. {@code destination}: the server's address and
 * port, e.g. "17.253.144.10:443". {@code state}: "connecting", "open", "closing" or "closed".
 * {@code down}: what it has sent to the device, e.g. "1.2 MiB". {@code up}: what the device has
 * sent on it. {@code downBytes}: {@code down} in bytes, for sorting and rates. {@code upBytes}:
 * {@code up} in bytes. {@code latency}: its lowest round trip to the device, e.g. "5.8 ms", or
 * empty. {@code server}: how long connecting to the server took, a round trip from Espresso to
 * it, or empty (UDP, or not connected yet). {@code serverMicros}: {@code server} in
 * microseconds, or -1. {@code retransmitted}: the share of its data resent to the device, e.g.
 * "2.1%", or empty if none was, or too little was sent to tell. {@code age}: how long ago it
 * opened, e.g. "3m 07s". {@code ageSeconds}: {@code age} in seconds. {@code idle}: how long
 * since it last carried anything.
 */
public record Connection(
        String id,
        String protocol,
        String style,
        @Nullable String host,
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

    public Connection {
        checkNotNull(id, "ID cannot be null.");
        checkNotNull(protocol, "Protocol cannot be null.");
        checkNotNull(style, "Style cannot be null.");
        checkNotNull(hostSource, "Host source cannot be null.");
        checkNotNull(destination, "Destination cannot be null.");
        checkNotNull(state, "State cannot be null.");
        checkNotNull(down, "Down cannot be null.");
        checkNotNull(up, "Up cannot be null.");
        checkNotNull(latency, "Latency cannot be null.");
        checkNotNull(server, "Server cannot be null.");
        checkNotNull(retransmitted, "Retransmitted cannot be null.");
        checkNotNull(age, "Age cannot be null.");
        checkNotNull(idle, "Idle cannot be null.");
    }

}
