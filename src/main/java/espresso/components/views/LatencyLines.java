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

import espresso.engine.metrics.LatencyHistory;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.OptionalLong;

/**
 * The latency lines over the {@link Charts}' traffic, as SVG paths: each chart point's lowest round
 * trip, with gaps where there was none.
 */
final class LatencyLines {

    /**
     * Headroom above a chart's highest latency, so a steady line sits below the top edge.
     */
    private static final double LATENCY_HEADROOM = 1.25;

    private LatencyLines() {
    }

    /**
     * A latency line on its own scale: see {@link #line(long[], long, Chart)}.
     */
    /* package */ static String path(
            final LatencyHistory.Snapshot latency,
            final Chart chart) {
        final long[] lowest = lowestPerPoint(latency, chart.points());
        return line(lowest, highest(lowest), chart);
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
     * Each chart point's lowest round trip, or {@link LatencyHistory#NONE}.
     */
    /* package */ static long[] lowestPerPoint(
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

    /**
     * A latency line: each chart point's lowest round trip, scaled to {@code highest}, and broken
     * (a new subpath) wherever there was none, so a quiet hour isn't drawn as zero.
     */
    /* package */ static String line(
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
     * The highest of the chart points, or {@link LatencyHistory#NONE} if none has a round trip.
     */
    /* package */ static long highest(
            final long... lowest) {
        return Arrays.stream(lowest).max().orElse(LatencyHistory.NONE);
    }

}
