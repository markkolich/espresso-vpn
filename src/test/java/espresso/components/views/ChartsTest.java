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

import com.google.common.collect.ImmutableList;
import com.google.common.collect.Lists;
import com.google.common.primitives.Longs;
import espresso.engine.metrics.CounterHistory;
import espresso.engine.metrics.GaugeHistory;
import espresso.engine.metrics.LatencyHistory;
import espresso.engine.metrics.TrafficHistory;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.OptionalLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class ChartsTest {

    private static final Chart SMALL = new Chart(96, 192, 28);

    @Test
    public void drawsChartsScaledToTheBusierDirectionTest() {
        final List<Long> quiet = Collections.nCopies(TrafficHistory.BUCKETS, 0L);
        final List<Long> busy = Lists.newArrayList(quiet);
        // The newest 15 minutes: 1 KiB a minute down.
        for (int i = TrafficHistory.BUCKETS - 15; i < TrafficHistory.BUCKETS; i++) {
            busy.set(i, 1024L);
        }

        final Sparkline line = Charts.chart(new TrafficHistory.Snapshot(TrafficHistory.BUCKET_MILLIS,
                quiet, busy), SMALL);
        final String[] down = line.down().split(" ");
        assertEquals(96, down.length);
        assertEquals("0.0,27.0", down[0]);
        assertEquals("192.0,1.0", down[95]);
        assertTrue(line.up().endsWith("192.0,27.0"));
        assertEquals("Last 24 hours: 15.0 KiB down, 0 B up; busiest minute 1.0 KiB (137 bit/s)", line.summary());
        final TrafficHistory.Snapshot none = new TrafficHistory.Snapshot(TrafficHistory.BUCKET_MILLIS, quiet, quiet);
        assertEquals("Last 24 hours: 0 B down, 0 B up", Charts.chart(none, SMALL).summary());
    }

    @Test
    public void latencyLineBreaksWhereNothingWasMeasuredTest() {
        final List<Long> minutes = Lists.newArrayList(Collections.nCopies(TrafficHistory.BUCKETS,
                LatencyHistory.NONE));
        // 15 minutes per point: point 0 at 40 ms, point 2 at 20 ms (its lowest), point 95 at 20 ms.
        minutes.set(0, 40_000L);
        minutes.set(30, 25_000L);
        minutes.set(31, 20_000L);
        minutes.set(TrafficHistory.BUCKETS - 1, 20_000L);
        final LatencyHistory.Snapshot latency = new LatencyHistory.Snapshot(TrafficHistory.BUCKET_MILLIS, minutes);
        // Height 26 inside the margins, scaled to 40 ms x 1.25: 40 ms at y 6.2, 20 ms at y 16.6.
        assertEquals("M0.0,6.2 L0.0,6.2 M4.0,16.6 L4.0,16.6 M192.0,16.6 L192.0,16.6",
                LatencyLines.path(latency, SMALL));
        assertEquals(OptionalLong.of(25_000L), LatencyLines.typical(latency));
        // Filling point 1 joins points 0 to 2 into one line.
        minutes.set(15, 40_000L);

        assertTrue(LatencyLines.path(new LatencyHistory.Snapshot(TrafficHistory.BUCKET_MILLIS, minutes), SMALL)
                .startsWith("M0.0,6.2 L0.0,6.2 L2.0,6.2 L4.0,16.6 M192.0,16.6"));
        final List<Long> quiet = Collections.nCopies(TrafficHistory.BUCKETS, 0L);
        final Sparkline line = Charts.chart(new TrafficHistory.Snapshot(TrafficHistory.BUCKET_MILLIS, quiet,
                quiet), latency, null, SMALL);
        assertEquals("Last 24 hours: 0 B down, 0 B up; typical latency 25 ms to the device", line.summary());
        assertEquals("", LatencyLines.path(new LatencyHistory.Snapshot(TrafficHistory.BUCKET_MILLIS,
                Collections.nCopies(TrafficHistory.BUCKETS, LatencyHistory.NONE)), SMALL));
    }

    @Test
    public void bothLatencyLinesShareOneScaleTest() {
        final List<Long> device = Lists.newArrayList(Collections.nCopies(TrafficHistory.BUCKETS, LatencyHistory.NONE));
        final List<Long> internet = Lists.newArrayList(device);
        device.set(0, 10_000L);
        internet.set(0, 40_000L);
        final List<Long> quiet = Collections.nCopies(TrafficHistory.BUCKETS, 0L);
        final Sparkline line = Charts.chart(new TrafficHistory.Snapshot(TrafficHistory.BUCKET_MILLIS, quiet,
                quiet), new LatencyHistory.Snapshot(TrafficHistory.BUCKET_MILLIS, device),
                new LatencyHistory.Snapshot(TrafficHistory.BUCKET_MILLIS, internet), SMALL);
        // Both scaled to 40 ms x 1.25, in a height of 26: 40 ms at y 6.2, 10 ms at y 21.8.
        assertEquals("M0.0,21.8 L0.0,21.8", line.latency());
        assertEquals("M0.0,6.2 L0.0,6.2", line.internet());
        assertTrue(line.summary().endsWith("; typical latency 10 ms to the device, 40 ms to the internet"));
    }

    @Test
    public void lossBarsSkipPointsWithTooLittleDataTest() {
        // Five minutes per point: point 0 resent 10 of 100, point 1 only 10 sent, the last none resent.
        final long[] sent = new long[TrafficHistory.BUCKETS];
        final long[] resent = new long[TrafficHistory.BUCKETS];
        sent[0] = 100L;
        resent[0] = 10L;
        sent[5] = 10L;
        resent[5] = 5L;
        sent[TrafficHistory.BUCKETS - 1] = 200L;
        final LossChart loss = Charts.lossChart(counters(sent, resent), Charts.STRIP_CHART);
        // Height 46 inside the margins, scaled to the worst point's 10%.
        assertEquals("M0.0,47.0 V1.0", loss.bars());
        assertEquals("4.8% resent in the last 24 hours; worst 5 minutes 10%", loss.summary());
        // A trace of loss is drawn against at least 5%.
        resent[0] = 1L;
        resent[5] = 0L;

        assertEquals("M0.0,47.0 V37.8", Charts.lossChart(counters(sent, resent), Charts.STRIP_CHART).bars());
        assertEquals("Nothing resent in the last 24 hours",
                Charts.lossChart(counters(sent, new long[TrafficHistory.BUCKETS]), Charts.STRIP_CHART).summary());
    }

    @Test
    public void connectionsShareOneScaleTest() {
        final long[] opened = new long[TrafficHistory.BUCKETS];
        opened[0] = 10L;
        opened[1] = 5L;
        final List<Long> peaks = Lists.newArrayList(Collections.nCopies(TrafficHistory.BUCKETS, 0L));
        peaks.set(0, 2L);
        peaks.set(1, 6L);
        final ConnectionsChart connections = Charts.connectionsChart(counters(opened),
                new GaugeHistory.Snapshot(TrafficHistory.BUCKET_MILLIS, peaks, 1L), Charts.STRIP_CHART);

        // Scaled to the 6 open: 15 opened in point 0's five minutes is 3 a minute, half way up.
        assertTrue(connections.open().startsWith("0.0,1.0 2.5,47.0 "));
        assertEquals("M0.0,47.0 V24.0", connections.opened());
        assertEquals("1 open now, at most 6 at once; 15 opened in the last 24 hours, 10 in the busiest minute",
                connections.summary());
    }

    @Test
    public void roamingDrawsSwitchesUpAndLoginsDownTest() {
        final long[] switches = new long[TrafficHistory.BUCKETS];
        final long[] atOnce = new long[TrafficHistory.BUCKETS];
        final long[] soon = new long[TrafficHistory.BUCKETS];
        final long[] late = new long[TrafficHistory.BUCKETS];
        switches[0] = 1L;
        atOnce[1] = 1L;
        late[4] = 1L;
        soon[5] = 1L;
        final RoamingChart roaming = Charts.roamingChart(counters(switches, atOnce, soon, late), Charts.STRIP_CHART);

        // The two logins of point 0's five minutes fill the lower half; its one switch, half the upper.
        assertEquals("M0.0,24.0 V12.5", roaming.switches());
        assertEquals("M0.0,24.0 V47.0 M2.5,24.0 V35.5", roaming.logins());
        assertEquals("1 network switch and 3 new logins in the last 24 hours", roaming.summary());
        assertEquals("1 under 10 seconds, 1 up to a minute, 1 longer", roaming.silences());
    }

    @Test
    public void roamingIsEmptyForADeviceThatNeverMovedTest() {
        final long[] none = new long[TrafficHistory.BUCKETS];
        final RoamingChart roaming = Charts.roamingChart(counters(none, none, none, none), Charts.STRIP_CHART);
        assertEquals("", roaming.switches());
        assertEquals("", roaming.logins());
        assertEquals("0 network switches and 0 new logins in the last 24 hours", roaming.summary());
        assertEquals("", roaming.silences());
    }

    @Test
    public void mixIsBiggestFirstWithoutWhatWasntUsedTest() {
        final long[] tcp = new long[TrafficHistory.BUCKETS];
        final long[] udp = new long[TrafficHistory.BUCKETS];
        final long[] quic = new long[TrafficHistory.BUCKETS];
        tcp[0] = 600L;
        udp[0] = 4L;
        quic[TrafficHistory.BUCKETS - 1] = 396L;
        final List<Share> mix = Charts.mix(counters(tcp, udp, quic, new long[TrafficHistory.BUCKETS]));
        assertEquals(ImmutableList.of(
                new Share("TCP", "tcp", "60%", "60.0%", "600 B"),
                new Share("QUIC", "quic", "40%", "39.6%", "396 B"),
                new Share("UDP", "udp", "<1%", "0.4%", "4 B")), mix);
        final long[] none = new long[TrafficHistory.BUCKETS];

        assertTrue(Charts.mix(counters(none, none, none, none)).isEmpty());
    }

    @Test
    public void peakRateComesFromTheBusiestMinuteTest() {
        final List<Long> busy = Collections.nCopies(TrafficHistory.BUCKETS, 1024L);
        final TrafficHistory.Snapshot day = new TrafficHistory.Snapshot(TrafficHistory.BUCKET_MILLIS, busy, busy);
        assertTrue(Charts.chart(day, Charts.OVERVIEW_CHART).summary().endsWith("busiest minute 1.0 KiB (137 bit/s)"));
        assertEquals("137 bit/s", Charts.chart(day, Charts.DEVICE_CHART).peak());
        assertEquals(288, Charts.chart(day, Charts.DEVICE_CHART).down().split(" ").length);
    }

    @Test
    public void combinesEveryDevicesTrafficTest() {
        final List<Long> one = Collections.nCopies(TrafficHistory.BUCKETS, 1L);
        final List<Long> two = Collections.nCopies(TrafficHistory.BUCKETS, 2L);
        final TrafficHistory.Snapshot total = Charts.combine(ImmutableList.of(
                new TrafficHistory.Snapshot(TrafficHistory.BUCKET_MILLIS, one, two),
                new TrafficHistory.Snapshot(TrafficHistory.BUCKET_MILLIS, two, one)));
        assertEquals(Collections.nCopies(TrafficHistory.BUCKETS, 3L), total.received());
        assertEquals(Collections.nCopies(TrafficHistory.BUCKETS, 3L), total.sent());
        assertEquals(Collections.nCopies(TrafficHistory.BUCKETS, 0L), Charts.combine(ImmutableList.of()).sent());
    }

    @Test
    public void burstIsNotAveragedAwayTest() {
        final List<Long> burst = Lists.newArrayList(Collections.nCopies(TrafficHistory.BUCKETS, 0L));
        // 600 MB in the last minute alone: 80 Mbit/s, whatever the chart's point size.
        burst.set(TrafficHistory.BUCKETS - 1, 600_000_000L);
        final TrafficHistory.Snapshot day = new TrafficHistory.Snapshot(TrafficHistory.BUCKET_MILLIS,
                Collections.nCopies(TrafficHistory.BUCKETS, 0L), burst);
        assertEquals("80.0 Mbit/s", Charts.chart(day, Charts.TOTAL_CHART).peak());
        assertEquals("80.0 Mbit/s", Charts.chart(day, Charts.DEVICE_CHART).peak());
    }

    private static CounterHistory.Snapshot counters(
            final long[]... series) {
        final ImmutableList.Builder<List<Long>> lists = ImmutableList.builder();
        final ImmutableList.Builder<Long> totals = ImmutableList.builder();
        for (final long[] minutes : series) {
            lists.add(Longs.asList(minutes));
            totals.add(Arrays.stream(minutes).sum());
        }

        return new CounterHistory.Snapshot(TrafficHistory.BUCKET_MILLIS, lists.build(), totals.build());
    }

}
