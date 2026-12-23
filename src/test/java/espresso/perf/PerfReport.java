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

package espresso.perf;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import com.google.common.collect.Lists;
import com.google.common.collect.Maps;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * What a performance run measured, per JAR, and how each compares with the first, the baseline.
 */
/* package */ final class PerfReport {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final int SHORT_HASH = 8;
    private static final double PERCENT = 100.0;

    private final List<Result> results_;

    /**
     * One measured quantity: its label, unit, which way is better, and whether it can fail a run
     * ({@link #regressions}). The pings can't: a loopback round trip of about a millisecond, mostly
     * the loop waking from idle, moved by a third from run to run of the same JAR.
     */
    /* package */ enum Metric {

        LOGINS_PER_SECOND("IKE logins a second, one after another", "/s", true, true),
        LOGIN_MILLIS("IKE login, median", "ms", false, true),
        PING_P50_MICROS("Ping to the gateway, median", "µs", false, false),
        PING_P99_MICROS("Ping to the gateway, 99th percentile", "µs", false, false),
        ONE_FLOW_MBITS("One download, one device", "Mbit/s", true, true),
        FOUR_DEVICES_MBITS("Four devices downloading at once, in all", "Mbit/s", true, true);

        private final String label_;
        private final String unit_;
        private final boolean higherIsBetter_;
        private final boolean gated_;

        Metric(
                final String label,
                final String unit,
                final boolean higherIsBetter,
                final boolean gated) {
            label_ = label;
            unit_ = unit;
            higherIsBetter_ = higherIsBetter;
            gated_ = gated;
        }

    }

    /**
     * What one JAR measured.
     */
    /* package */ record Result(
            String jar,
            String sha256,
            Map<Metric, Double> metrics) {

    }

    /* package */ PerfReport(
            final List<Result> results) {
        results_ = ImmutableList.copyOf(results);
    }

    /**
     * One JAR's passes, averaged metric by metric.
     */
    /* package */ static Result mean(
            final List<Result> passes) {
        final Map<Metric, Double> metrics = Maps.newEnumMap(Metric.class);
        for (final Metric metric : Metric.values()) {
            double sum = 0.0;
            for (final Result pass : passes) {
                sum += pass.metrics().get(metric);
            }

            metrics.put(metric, sum / passes.size());
        }

        final Result first = passes.get(0);

        return new Result(first.jar(), first.sha256(), metrics);
    }

    /**
     * A Markdown table: a row per metric, a column per JAR, each after the first with its change
     * from the first.
     */
    /* package */ String toMarkdown() {
        final StringBuilder table = new StringBuilder("| Metric |");
        for (final Result result : results_) {
            table.append(' ')
                    .append(result.jar())
                    .append(" (")
                    .append(result.sha256(), 0, SHORT_HASH)
                    .append(") |");
        }

        table.append("\n|---|");
        table.append("---:|".repeat(results_.size()));
        table.append('\n');
        final Result baseline = results_.get(0);
        for (final Metric metric : Metric.values()) {
            table.append("| ")
                    .append(metric.label_)
                    .append(" (")
                    .append(metric.unit_)
                    .append(") |");
            for (final Result result : results_) {
                final double value = result.metrics().get(metric);
                table.append(' ')
                        .append(format(value));
                if (result != baseline) {
                    table.append(String.format(Locale.ROOT, " (%+.1f%%)", change(baseline, result, metric)));
                }

                table.append(" |");
            }

            table.append('\n');
        }

        return table.toString();
    }

    /**
     * Writes the report to {@code directory}: report.md, and report.json for tools.
     */
    /* package */ void write(
            final Path directory) throws IOException {
        Files.createDirectories(directory);
        Files.writeString(directory.resolve("report.md"), toMarkdown(), StandardCharsets.UTF_8);
        final List<Map<String, Object>> json = Lists.newArrayList();
        for (final Result result : results_) {
            final ImmutableMap.Builder<String, Object> metrics = ImmutableMap.builder();
            final Map<Metric, Double> measured = result.metrics();
            measured.forEach((metric, value) -> metrics.put(metric.name(), value));
            final Map<String, Object> values = metrics.build();
            json.add(ImmutableMap.of("jar", result.jar(), "sha256", result.sha256(), "metrics", values));
        }

        final Path file = directory.resolve("report.json");
        MAPPER.writerWithDefaultPrettyPrinter()
                .writeValue(file.toFile(), json);
    }

    /**
     * The metrics of each JAR after the first that are worse than the first's by more than
     * {@code maxRegression} (0.25: a quarter), described; none if there is one JAR. Only the gated
     * metrics count.
     */
    /* package */ List<String> regressions(
            final double maxRegression) {
        final ImmutableList.Builder<String> regressions = ImmutableList.builder();
        final Result baseline = results_.get(0);
        for (final Result result : results_.subList(1, results_.size())) {
            for (final Metric metric : Metric.values()) {
                final double change = change(baseline, result, metric);
                final double worse = metric.higherIsBetter_ ? -change : change;
                if (metric.gated_ && worse > maxRegression * PERCENT) {
                    final Map<Metric, Double> now = result.metrics();
                    final Map<Metric, Double> before = baseline.metrics();
                    regressions.add(result.jar() + ": " + metric.label_ + " " + format(now.get(metric)) + " "
                            + metric.unit_ + ", was " + format(before.get(metric)));
                }
            }
        }

        return regressions.build();
    }

    /**
     * How {@code result}'s {@code metric} differs from {@code baseline}'s, in percent of it.
     */
    private static double change(
            final Result baseline,
            final Result result,
            final Metric metric) {
        final double before = baseline.metrics().get(metric);
        final double after = result.metrics().get(metric);

        return before == 0.0 ? 0.0 : (after - before) / before * PERCENT;
    }

    private static String format(
            final double value) {
        return String.format(Locale.ROOT, value >= 100.0 ? "%.0f" : "%.1f", value);
    }

}
