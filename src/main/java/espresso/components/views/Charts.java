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
import com.google.common.primitives.Longs;
import espresso.engine.metrics.Activity;
import espresso.engine.metrics.CounterHistory;
import espresso.engine.metrics.GaugeHistory;
import espresso.engine.metrics.LatencyHistory;
import espresso.engine.metrics.Protocol;
import espresso.engine.metrics.RoamingHistory;
import espresso.engine.metrics.TrafficHistory;

import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.OptionalLong;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

/**
 * The status pages' charts, drawn as SVG paths and polylines in a {@link Chart}'s viewBox:
 * each device's traffic with its latency to the device and to the internet, the share of TCP data
 * resent, its connections, its roaming, and its traffic mix. Also the numbers that come with them.
 */
public final class Charts {

    /**
     * The overview's charts: 96 points (15 minutes each) across the last 24 hours, stretched to
     * the page's width, so every device's chart lines up with the next.
     */
    /* package */ static final Chart OVERVIEW_CHART = new Chart(96, 288, 36);

    /**
     * A device's own page: 288 points, 5 minutes each.
     */
    /* package */ static final Chart DEVICE_CHART = new Chart(288, 720, 160);

    /**
     * The overview's chart of every device together: the same 96 points as each device's, so the
     * three line up, drawn taller.
     */
    /* package */ static final Chart TOTAL_CHART = new Chart(96, 288, 72);

    /**
     * A device page's smaller charts, retransmissions and connections: the same 288 points as its
     * traffic chart, so they line up under it.
     */
    /* package */ static final Chart STRIP_CHART = new Chart(288, 720, 48);

    /**
     * Fewer data segments than this in a chart point say nothing about loss: one resent of three
     * would read as 33%.
     */
    private static final long MIN_SEGMENTS = 20L;

    /**
     * The retransmission chart's scale goes at least this high, so a trace of loss looks small.
     */
    private static final double MIN_LOSS_SCALE = 0.05;

    /**
     * Headroom above a chart's highest latency, so a steady line sits below the top edge.
     */
    private static final double LATENCY_HEADROOM = 1.25;

    private Charts() {
    }

    /**
     * Traffic down (to the device) and up over the last 24 hours.
     */
    /* package */ static long[] dayTotals(
            final TrafficHistory.Snapshot traffic) {
        return new long[] {
            traffic.sent().stream().mapToLong(Long::longValue).sum(),
            traffic.received().stream().mapToLong(Long::longValue).sum(),
        };
    }

    /**
     * Sums the per-minute history into the chart's points and scales both lines to the busier
     * one's peak, so they compare.
     */
    /* package */ static Sparkline chart(
            final TrafficHistory.Snapshot traffic,
            final Chart chart) {
        return chart(traffic, null, null, chart);
    }

    /**
     * As {@link #chart(TrafficHistory.Snapshot, Chart)}, with the device's latency drawn over it,
     * to the device and to the internet, both on one scale of their own: where the two lines part
     * shows which half of the path is slow.
     *
     * <p>{@code latency}: the device's round trips, or null for no latency lines. {@code internet}:
     * the round trips to the internet, or null for no such line.
     */
    /* package */ static Sparkline chart(
            final TrafficHistory.Snapshot traffic,
            final LatencyHistory.Snapshot latency,
            final LatencyHistory.Snapshot internet,
            final Chart chart) {
        final long[] down = downsample(traffic.sent(), chart.points());
        final long[] up = downsample(traffic.received(), chart.points());
        long peak = 0L;
        long totalDown = 0L;
        long totalUp = 0L;
        for (int i = 0; i < chart.points(); i++) {
            peak = Math.max(peak, Math.max(down[i], up[i]));
            totalDown += down[i];
            totalUp += up[i];
        }

        // The peak rate comes from the per-minute history, the finest there is: averaged over a whole
        // chart point, a minute's burst would read as a fraction of what it was.
        final long busiestMinute = Math.max(max(traffic.sent()), max(traffic.received()));
        final String peakRate = busiestMinute > 0 ? Formats.rate(busiestMinute, 1) : "";
        final OptionalLong typical = latency != null ? typical(latency) : OptionalLong.empty();
        final OptionalLong typicalInternet = internet != null ? typical(internet) : OptionalLong.empty();
        final String internetSummary = (typical.isPresent() ? ", " : "; typical latency ")
                + Formats.milliseconds(typicalInternet) + " to the internet";
        final String summary = "Last 24 hours: " + Formats.bytes(totalDown) + " down, " + Formats.bytes(totalUp) + " up"
                + (busiestMinute > 0 ? "; busiest minute " + Formats.bytes(busiestMinute) + " (" + peakRate + ")" : "")
                + (typical.isPresent() ? "; typical latency " + Formats.milliseconds(typical) + " to the device" : "")
                + (typicalInternet.isPresent() ? internetSummary : "");
        final long[] lowest = latency != null ? lowestPerPoint(latency, chart.points()) : new long[0];
        final long[] lowestInternet = internet != null ? lowestPerPoint(internet, chart.points()) : new long[0];
        final long highest = Math.max(highest(lowest), highest(lowestInternet));

        return new Sparkline(points(down, peak, chart), points(up, peak, chart),
                latencyLine(lowest, highest, chart), latencyLine(lowestInternet, highest, chart), summary, peakRate);
    }

    /**
     * The share of data segments that were retransmissions, e.g. "0.4%", or empty if too few
     * were sent to tell.
     */
    /* package */ static String retransmitted(
            final long segments,
            final long retransmitted) {
        return segments < MIN_SEGMENTS ? "" : Formats.percent((double) retransmitted / segments);
    }

    /**
     * A device's traffic over the last 24 hours by protocol, biggest first, leaving out what it
     * didn't use.
     */
    /* package */ static List<Share> mix(
            final CounterHistory.Snapshot mix) {
        final long total = Arrays.stream(Protocol.values()).mapToLong(p -> mix.day(p.ordinal())).sum();
        if (total == 0L) {
            return ImmutableList.of();
        }

        return Arrays.stream(Protocol.values())
                .filter(p -> mix.day(p.ordinal()) > 0L)
                .sorted(Comparator.comparingLong((Protocol p) -> mix.day(p.ordinal())).reversed())
                .map(p -> {
                    final double fraction = (double) mix.day(p.ordinal()) / total;
                    final double percent = fraction * Formats.PERCENT;
                    final String name = p == Protocol.OTHER ? "Other" : p.name();
                    final String key = p.name().toLowerCase(Locale.US);
                    return new Share(name, key,
                            percent < 1.0 ? "<1%" : String.format(Locale.US, "%.0f%%", percent),
                            String.format(Locale.US, "%.1f%%", percent), Formats.bytes(mix.day(p.ordinal())));
                })
                .collect(ImmutableList.toImmutableList());
    }

    /**
     * Bars of each chart point's share of TCP data resent to the device, scaled to the worst of
     * them but never below {@link #MIN_LOSS_SCALE}. Points with too little data to tell have none.
     */
    /* package */ static LossChart lossChart(
            final CounterHistory.Snapshot segments,
            final Chart chart) {
        final long[] sent = downsample(segments.series(Activity.SEGMENTS), chart.points());
        final long[] resent = downsample(segments.series(Activity.RETRANSMITTED), chart.points());
        double worst = 0.0;
        for (int i = 0; i < sent.length; i++) {
            if (sent[i] >= MIN_SEGMENTS) {
                worst = Math.max(worst, (double) resent[i] / sent[i]);
            }
        }

        final double scale = Math.max(worst, MIN_LOSS_SCALE);
        final double height = chart.height() - 2.0;
        final double step = (double) chart.width() / (chart.points() - 1);
        final StringBuilder bars = new StringBuilder();
        for (int i = 0; i < sent.length; i++) {
            if (sent[i] >= MIN_SEGMENTS && resent[i] > 0) {
                final double y = 1.0 + height - (double) resent[i] / sent[i] * height / scale;
                if (!bars.isEmpty()) {
                    bars.append(' ');
                }

                bars.append(String.format(Locale.US, "M%.1f,%.1f V%.1f", i * step, 1.0 + height, y));
            }
        }

        final long daySent = segments.day(Activity.SEGMENTS);
        final long dayResent = segments.day(Activity.RETRANSMITTED);
        final String summary;
        if (daySent < MIN_SEGMENTS) {
            summary = "Too little TCP data sent in the last 24 hours to tell";
        } else if (dayResent == 0L) {
            summary = "Nothing resent in the last 24 hours";
        } else {
            final int minutes = segments.series(Activity.SEGMENTS).size() / chart.points();
            summary = retransmitted(daySent, dayResent) + " resent in the last 24 hours; worst " + minutes
                    + " minutes " + Formats.percent(worst);
        }

        return new LossChart(bars.toString(), summary);
    }

    /**
     * Each chart point's most TCP connections open at once (a line) and connections opened per
     * minute (bars), on one scale.
     */
    /* package */ static ConnectionsChart connectionsChart(
            final CounterHistory.Snapshot opened,
            final GaugeHistory.Snapshot open,
            final Chart chart) {
        final List<Long> openedMinutes = opened.series(0);
        final int perPoint = Math.max(1, openedMinutes.size() / chart.points());
        final long[] openedPerPoint = downsample(openedMinutes, chart.points());
        final long[] mostOpen = new long[chart.points()];
        final List<Long> peaks = open.peaks();
        for (int i = 0; i < peaks.size(); i++) {
            final int point = Math.min(chart.points() - 1, i / perPoint);
            mostOpen[point] = Math.max(mostOpen[point], peaks.get(i));
        }

        final double[] openedPerMinute = Arrays.stream(openedPerPoint).mapToDouble(n -> (double) n / perPoint)
                .toArray();
        final double scale = Math.max(1.0, Math.max(Arrays.stream(mostOpen).max().orElse(0L),
                Arrays.stream(openedPerMinute).max().orElse(0.0)));
        final double height = chart.height() - 2.0;
        final double step = (double) chart.width() / (chart.points() - 1);
        final StringBuilder line = new StringBuilder();
        final StringBuilder bars = new StringBuilder();
        for (int i = 0; i < chart.points(); i++) {
            if (i > 0) {
                line.append(' ');
            }

            line.append(String.format(Locale.US, "%.1f,%.1f", i * step, 1.0 + height - mostOpen[i] * height / scale));
            if (openedPerMinute[i] > 0.0) {
                if (!bars.isEmpty()) {
                    bars.append(' ');
                }

                bars.append(String.format(Locale.US, "M%.1f,%.1f V%.1f", i * step, 1.0 + height,
                        1.0 + height - openedPerMinute[i] * height / scale));
            }
        }

        final long peakOpen = open.peaks().stream().mapToLong(Long::longValue).max().orElse(0L);
        final long busiest = max(openedMinutes);
        final long day = opened.day(0);
        final String summary = open.current() + " open now, at most " + peakOpen + " at once; " + day
                + " opened in the last 24 hours" + (busiest > 0 ? ", " + busiest + " in the busiest minute" : "");

        return new ConnectionsChart(line.toString(), bars.toString(), summary);
    }

    /**
     * Each chart point's network switches (bars up from the middle) and new logins (bars down).
     */
    /* package */ static RoamingChart roamingChart(
            final CounterHistory.Snapshot roaming,
            final Chart chart) {
        final long[] switches = downsample(roaming.series(RoamingHistory.SWITCHES), chart.points());
        final long[] atOnce = downsample(roaming.series(RoamingHistory.LOGINS_AT_ONCE), chart.points());
        final long[] soon = downsample(roaming.series(RoamingHistory.LOGINS_SOON), chart.points());
        final long[] late = downsample(roaming.series(RoamingHistory.LOGINS_LATE), chart.points());
        final long[] logins = new long[chart.points()];
        Arrays.setAll(logins, i -> atOnce[i] + soon[i] + late[i]);
        final long most = Math.max(1L, Math.max(highest(switches), highest(logins)));

        final long daySwitches = roaming.day(RoamingHistory.SWITCHES);
        final long dayAtOnce = roaming.day(RoamingHistory.LOGINS_AT_ONCE);
        final long daySoon = roaming.day(RoamingHistory.LOGINS_SOON);
        final long dayLate = roaming.day(RoamingHistory.LOGINS_LATE);
        final long dayLogins = dayAtOnce + daySoon + dayLate;
        final String summary = daySwitches + " network switch" + (daySwitches == 1L ? "" : "es") + " and "
                + dayLogins + " new login" + (dayLogins == 1L ? "" : "s") + " in the last 24 hours";
        final String silences = dayLogins == 0L ? "" : dayAtOnce + " under 10 seconds, " + daySoon
                + " up to a minute, " + dayLate + " longer";

        return new RoamingChart(barsFromTheMiddle(switches, most, chart, -1.0),
                barsFromTheMiddle(logins, most, chart, 1.0), summary, silences);
    }

    /**
     * A latency line on its own scale: see {@link #latencyLine(long[], long, Chart)}.
     */
    /* package */ static String latencyPath(
            final LatencyHistory.Snapshot latency,
            final Chart chart) {
        final long[] lowest = lowestPerPoint(latency, chart.points());
        return latencyLine(lowest, highest(lowest), chart);
    }

    /**
     * The median of the per-minute lowest round trips: what the device's latency usually is.
     */
    /* package */ static OptionalLong typical(
            final LatencyHistory.Snapshot latency) {
        final long[] measured = latency.lowestMicros().stream()
                .mapToLong(Long::longValue)
                .filter(micros -> micros != LatencyHistory.NONE)
                .sorted()
                .toArray();
        return measured.length == 0 ? OptionalLong.empty() : OptionalLong.of(measured[measured.length / 2]);
    }

    /**
     * Every device's traffic together, minute by minute.
     */
    /* package */ static TrafficHistory.Snapshot combine(
            final List<TrafficHistory.Snapshot> snapshots) {
        final long[] sent = new long[TrafficHistory.BUCKETS];
        final long[] received = new long[TrafficHistory.BUCKETS];
        for (final TrafficHistory.Snapshot snapshot : snapshots) {
            for (int i = 0; i < TrafficHistory.BUCKETS; i++) {
                sent[i] += snapshot.sent().get(i);
                received[i] += snapshot.received().get(i);
            }
        }

        return new TrafficHistory.Snapshot(TrafficHistory.BUCKET_MILLIS, Longs.asList(received), Longs.asList(sent));
    }

    /**
     * Each chart point's lowest round trip, or {@link LatencyHistory#NONE}.
     */
    private static long[] lowestPerPoint(
            final LatencyHistory.Snapshot latency,
            final int points) {
        final List<Long> minutes = latency.lowestMicros();
        final long[] lowest = new long[points];
        Arrays.fill(lowest, LatencyHistory.NONE);
        final int perPoint = Math.max(1, minutes.size() / points);
        for (int i = 0; i < minutes.size(); i++) {
            final int point = Math.min(points - 1, i / perPoint);
            final long micros = minutes.get(i);
            if (micros != LatencyHistory.NONE && (lowest[point] == LatencyHistory.NONE || micros < lowest[point])) {
                lowest[point] = micros;
            }
        }

        return lowest;
    }

    private static long highest(
            final long... lowest) {
        return Arrays.stream(lowest).max().orElse(LatencyHistory.NONE);
    }

    /**
     * A latency line: each chart point's lowest round trip, scaled to {@code highest}, and broken
     * (a new subpath) wherever there was none, so a quiet hour isn't drawn as zero.
     */
    private static String latencyLine(
            final long[] lowest,
            final long highest,
            final Chart chart) {
        if (highest == LatencyHistory.NONE || Arrays.stream(lowest).allMatch(micros -> micros == LatencyHistory.NONE)) {
            return "";
        }

        final double height = chart.height() - 2.0;
        final double scale = Math.max(1L, highest) * LATENCY_HEADROOM;
        final double step = (double) chart.width() / (lowest.length - 1);
        final StringBuilder sb = new StringBuilder(lowest.length * 12);
        boolean drawing = false;
        for (int i = 0; i < lowest.length; i++) {
            if (lowest[i] == LatencyHistory.NONE) {
                drawing = false;
                continue;
            }

            final double y = 1.0 + height - lowest[i] * height / scale;
            final String xy = String.format(Locale.US, "%.1f,%.1f", i * step, y);
            if (!sb.isEmpty()) {
                sb.append(' ');
            }

            // A point on its own is a zero-length segment, which the round line cap draws as a dot.
            sb.append(drawing ? "L" : "M").append(xy).append(drawing ? "" : " L" + xy);
            drawing = true;
        }

        return sb.toString();
    }

    /**
     * Bars from the chart's middle, up ({@code direction} -1) or down (1): {@code most} fills its half.
     */
    private static String barsFromTheMiddle(
            final long[] values,
            final long most,
            final Chart chart,
            final double direction) {
        final double middle = chart.height() / 2.0;
        final double step = (double) chart.width() / (chart.points() - 1);

        return IntStream.range(0, values.length)
                .filter(i -> values[i] > 0L)
                .mapToObj(i -> String.format(Locale.US, "M%.1f,%.1f V%.1f", i * step, middle,
                        middle + direction * values[i] * (middle - 1.0) / most))
                .collect(Collectors.joining(" "));
    }

    private static long max(
            final List<Long> values) {
        return values.stream().mapToLong(Long::longValue).max().orElse(0L);
    }

    private static long[] downsample(
            final List<Long> buckets,
            final int count) {
        final long[] points = new long[count];
        final int perPoint = Math.max(1, buckets.size() / count);
        for (int i = 0; i < buckets.size(); i++) {
            points[Math.min(count - 1, i / perPoint)] += buckets.get(i);
        }

        return points;
    }

    private static String points(
            final long[] values,
            final long peak,
            final Chart chart) {
        // A 1 unit margin top and bottom, so a line at either edge isn't clipped.
        final double height = chart.height() - 2.0;
        final double step = (double) chart.width() / (values.length - 1);
        final StringBuilder sb = new StringBuilder(values.length * 10);
        for (int i = 0; i < values.length; i++) {
            final double y = 1.0 + height - (peak > 0 ? values[i] * height / peak : 0.0);
            if (i > 0) {
                sb.append(' ');
            }

            sb.append(String.format(Locale.US, "%.1f,%.1f", i * step, y));
        }

        return sb.toString();
    }

}
