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

import com.google.common.collect.ImmutableMap;
import com.google.common.collect.Lists;
import com.google.common.net.MediaType;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Writes metrics in the Prometheus text exposition format, version 0.0.4: a {@code # HELP} and
 * {@code # TYPE} line per metric, then one line per sample, labels quoted and escaped.
 */
public final class PrometheusText {

    public static final MediaType MEDIA_TYPE = MediaType.parse("text/plain; version=0.0.4; charset=utf-8");

    private final List<String> lines_;

    public PrometheusText() {
        lines_ = Lists.newArrayList();
    }

    /**
     * Starts a metric: its name (counters end in {@code _total}), type and help text.
     */
    public PrometheusText metric(
            final String name,
            final String type,
            final String help) {
        lines_.add("# HELP " + name + " " + escapeHelp(help));
        lines_.add("# TYPE " + name + " " + type);

        return this;
    }

    public PrometheusText counter(
            final String name,
            final String help,
            final double value) {
        return metric(name, "counter", help).sample(name, ImmutableMap.of(), value);
    }

    public PrometheusText gauge(
            final String name,
            final String help,
            final double value) {
        return metric(name, "gauge", help).sample(name, ImmutableMap.of(), value);
    }

    /**
     * One sample of the metric last started.
     */
    public PrometheusText sample(
            final String name,
            final Map<String, String> labels,
            final double value) {
        final String labelText = labels.isEmpty() ? "" : labels.entrySet().stream()
                .map(label -> label.getKey() + "=\"" + escapeLabel(label.getValue()) + "\"")
                .collect(Collectors.joining(",", "{", "}"));
        lines_.add(name + labelText + " " + format(value));

        return this;
    }

    @Override
    public String toString() {
        return lines_.stream().map(line -> line + "\n").collect(Collectors.joining());
    }

    /* package */ static String format(
            final double value) {
        if (Double.isNaN(value)) {
            return "NaN";
        }

        if (Double.isInfinite(value)) {
            return value > 0 ? "+Inf" : "-Inf";
        }

        if (value == Math.rint(value) && Math.abs(value) < 1e15) {
            return Long.toString((long) value);
        }

        return String.format(Locale.ROOT, "%s", value);
    }

    /* package */ static String escapeLabel(
            final String value) {
        return value.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n");
    }

    private static String escapeHelp(
            final String value) {
        return value.replace("\\", "\\\\").replace("\n", "\\n");
    }

}
