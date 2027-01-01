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

package espresso.engine.metrics;

import javax.annotation.Nullable;
import java.util.List;

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * One client's activity, copied out of the event loop.
 *
 * <p>{@code id}: the client identity. {@code bytesReceived}: inner bytes received from the
 * client since startup. {@code bytesSent}: inner bytes sent to the client since startup.
 * {@code packetsReceived}: packets received from the client since startup. {@code packetsSent}:
 * packets sent to the client since startup. {@code connections}: successful connections since
 * startup. {@code authFailures}: failed authentications with this identity since startup.
 * {@code events}: the log, newest first. {@code traffic}: the last 24 hours of traffic.
 * {@code latency}: the last 24 hours of round-trip times to the device.
 * {@code internetLatency}: the last 24 hours of round-trip times from this server to the
 * internet, timed by the TCP connects made for the device. {@code segments}: the last 24 hours
 * of TCP data segments sent to the device: series {@link Activity#SEGMENTS} and {@link Activity#RETRANSMITTED}.
 * {@code connectionsOpened}: the last 24 hours of TCP connections the device opened.
 * {@code connectionsOpen}: the last 24 hours of the device's open TCP connections. {@code mix}:
 * the last 24 hours of the device's traffic, both ways, by {@link Protocol} (its ordinal is the
 * series). {@code roaming}: the last 24 hours of network switches and new logins, the series of
 * {@link RoamingHistory}.
 */
public record ClientSnapshot(
        String id,
        long bytesReceived,
        long bytesSent,
        long packetsReceived,
        long packetsSent,
        long connections,
        long authFailures,
        @Nullable List<Activity.Event> events,
        @Nullable TrafficHistory.Snapshot traffic,
        @Nullable LatencyHistory.Snapshot latency,
        @Nullable LatencyHistory.Snapshot internetLatency,
        @Nullable CounterHistory.Snapshot segments,
        @Nullable CounterHistory.Snapshot connectionsOpened,
        @Nullable GaugeHistory.Snapshot connectionsOpen,
        @Nullable CounterHistory.Snapshot mix,
        @Nullable CounterHistory.Snapshot roaming) {

    public ClientSnapshot {
        checkNotNull(id, "ID cannot be null.");
    }

}
