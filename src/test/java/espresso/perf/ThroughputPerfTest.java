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

import com.google.common.base.Splitter;
import com.google.common.collect.ImmutableList;
import com.google.common.collect.Lists;
import com.google.common.collect.Maps;
import com.google.common.primitives.Longs;
import espresso.AbstractEndToEndTest;
import espresso.TestIkeInitiator;
import espresso.TunnelTcpClient;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

/**
 * Measures built Espresso JARs, the first as the baseline: IKE logins a second,
 * ping latency to the gateway, and download throughput for one device and for four at once, over
 * the tunnel to a server on loopback. Each JAR runs as its own process with the service unit's JVM
 * flags ({@link PerfEspressoProcess}); the devices are the end-to-end tests' userspace IKE and TCP
 * clients, which ACK every segment and offer a 64 KiB window, so the numbers compare builds with
 * each other, not with a phone. After a warm-up pass that counts nothing, each JAR is measured
 * {@value #PASSES} times, in turn and then in reverse order, and the passes are averaged.
 *
 * <p>Not part of the build: {@code perf/run.sh} runs it in a Linux container (epoll, as on the
 * server) with {@code -Pperf}, the JARs in {@value #JARS_PROPERTY}, comma separated, and the config
 * in {@value #CONFIG_PROPERTY} ({@value #DEFAULT_CONFIG} by default). With
 * {@value #MAX_REGRESSION_PROPERTY} (0.25 for a quarter) it fails if a later JAR is worse than the
 * first by more than that on any metric. The report goes to {@code target/perf}.
 *
 * <p>Load stays small on purpose: at most four devices with one download each, a few hundred
 * pings, every timeout bounded.
 */
public final class ThroughputPerfTest {

    private static final String JARS_PROPERTY = "espresso.perf.jars";
    private static final String CONFIG_PROPERTY = "espresso.perf.config";
    private static final String DEFAULT_CONFIG = "perf/espresso-perf.conf";
    private static final String MAX_REGRESSION_PROPERTY = "espresso.perf.max-regression";
    private static final Path REPORT_DIRECTORY = Path.of("target", "perf");

    /**
     * The devices in espresso-perf.conf, with their keys.
     */
    private static final List<List<String>> DEVICES = ImmutableList.of(
            ImmutableList.of("alice", "alice-test-key-0123456789abcdef"),
            ImmutableList.of("bob@example.com", "bob-test-key-0123456789abcdef"),
            ImmutableList.of("carol", "carol-test-key-0123456789abcdef"),
            ImmutableList.of("dave", "dave-test-key-0123456789abcdef"));

    private static final int WARMUP_LOGINS = 5;
    private static final int LOGINS = 30;
    private static final int WARMUP_PINGS = 20;
    private static final int PINGS = 200;
    private static final long PING_SPACING_MILLIS = 5L;
    private static final long WARMUP_BYTES = 16L * 1024 * 1024;
    private static final long ONE_FLOW_BYTES = 64L * 1024 * 1024;
    private static final long PER_DEVICE_BYTES = 32L * 1024 * 1024;
    private static final int ROUNDS = 3;
    private static final int PASSES = 2;
    private static final int RECEIVE_TIMEOUT_MILLIS = 15_000;
    private static final double NANOS_PER_SECOND = 1e9;
    private static final double BITS_PER_MBIT = 1e6;
    private static final long NANOS_PER_MICRO = 1_000L;
    private static final double NANOS_PER_MILLI = 1e6;
    private static final int PERCENTILE_99 = 99;
    private static final int FIRST_CLIENT_PORT = 40_000;

    private final AtomicInteger nextClientPort_;

    public ThroughputPerfTest() {
        nextClientPort_ = new AtomicInteger(FIRST_CLIENT_PORT);
    }

    @Test
    public void measureEachJarTest() throws Exception {
        final String jars = System.getProperty(JARS_PROPERTY, "");
        assumeFalse(jars.isBlank(), "no JARs to measure: run perf/run.sh, or set " + JARS_PROPERTY);
        final Path config = Path.of(System.getProperty(CONFIG_PROPERTY, DEFAULT_CONFIG)).toAbsolutePath();

        final List<Path> paths = Lists.newArrayList();
        for (final String jar : Splitter.on(',').trimResults().omitEmptyStrings().split(jars)) {
            paths.add(Path.of(jar));
        }

        final Map<Path, List<PerfReport.Result>> passes = Maps.newLinkedHashMap();
        paths.forEach(path -> passes.put(path, Lists.newArrayList()));
        try (PerfDownloadSource source = PerfDownloadSource.start()) {
            // This JVM's own code (the devices' crypto, above all) is compiled as it runs: a pass
            // that counts nothing first, then the JARs in turn and in reverse, so none gains from
            // going later.
            measure(paths.get(0), config, source, "warmup");
            for (int pass = 0; pass < PASSES; pass++) {
                final List<Path> order = pass % 2 == 0 ? paths : Lists.reverse(paths);
                for (final Path path : order) {
                    passes.get(path).add(measure(path, config, source, "pass" + (pass + 1)));
                }
            }
        }

        final List<PerfReport.Result> results = Lists.newArrayList();
        passes.values().forEach(measured -> results.add(PerfReport.mean(measured)));

        final PerfReport report = new PerfReport(results);
        // perf/run.sh prints it.
        report.write(REPORT_DIRECTORY);

        final String maxRegression = System.getProperty(MAX_REGRESSION_PROPERTY, "");
        if (!maxRegression.isBlank()) {
            final List<String> regressions = report.regressions(Double.parseDouble(maxRegression));
            assertTrue(regressions.isEmpty(), "worse than the baseline: " + regressions);
        }
    }

    private PerfReport.Result measure(
            final Path jar,
            final Path config,
            final PerfDownloadSource source,
            final String pass) throws Exception {
        final String name = jar.getFileName().toString();
        final Path log = REPORT_DIRECTORY.resolve(name + "." + pass + ".log");
        try (PerfEspressoProcess espresso = PerfEspressoProcess.start(jar, config, source.getAddress(), log)) {
            final Map<PerfReport.Metric, Double> metrics = Maps.newEnumMap(PerfReport.Metric.class);
            logins(espresso, metrics);
            pings(espresso, metrics);
            metrics.put(PerfReport.Metric.ONE_FLOW_MBITS, oneFlow(espresso));
            metrics.put(PerfReport.Metric.FOUR_DEVICES_MBITS, fourDevices(espresso));

            return new PerfReport.Result(name, espresso.getSha256(), metrics);
        }
    }

    /**
     * Logins one after another, each disconnecting before the next: a key exchange on both sides,
     * then IKE_AUTH.
     */
    private static void logins(
            final PerfEspressoProcess espresso,
            final Map<PerfReport.Metric, Double> metrics) throws Exception {
        final List<Long> nanos = Lists.newArrayList();
        for (int i = 0; i < WARMUP_LOGINS + LOGINS; i++) {
            try (TestIkeInitiator phone = phone(espresso)) {
                final long start = System.nanoTime();
                phone.connect(DEVICES.get(0).get(0), DEVICES.get(0).get(1));
                final long elapsed = System.nanoTime() - start;
                phone.disconnect();
                if (i >= WARMUP_LOGINS) {
                    nanos.add(elapsed);
                }
            }
        }

        final long total = nanos.stream()
                .mapToLong(Long::longValue)
                .sum();
        metrics.put(PerfReport.Metric.LOGINS_PER_SECOND, LOGINS / (total / NANOS_PER_SECOND));
        metrics.put(PerfReport.Metric.LOGIN_MILLIS, percentile(nanos, 50) / NANOS_PER_MILLI);
    }

    private static void pings(
            final PerfEspressoProcess espresso,
            final Map<PerfReport.Metric, Double> metrics) throws Exception {
        final List<Long> micros = Lists.newArrayList();
        try (TestIkeInitiator phone = phone(espresso)) {
            phone.connect(DEVICES.get(0).get(0), DEVICES.get(0).get(1));
            for (int i = 0; i < WARMUP_PINGS + PINGS; i++) {
                final long start = System.nanoTime();
                AbstractEndToEndTest.ping(phone, i);
                final long elapsed = System.nanoTime() - start;
                if (i >= WARMUP_PINGS) {
                    micros.add(elapsed / NANOS_PER_MICRO);
                }

                Thread.sleep(PING_SPACING_MILLIS);
            }

            phone.disconnect();
        }

        metrics.put(PerfReport.Metric.PING_P50_MICROS, (double) percentile(micros, 50));
        metrics.put(PerfReport.Metric.PING_P99_MICROS, (double) percentile(micros, PERCENTILE_99));
    }

    /**
     * One device's one download, the median of {@link #ROUNDS}.
     */
    private double oneFlow(
            final PerfEspressoProcess espresso) throws Exception {
        final List<Long> mbits = Lists.newArrayList();
        try (TestIkeInitiator phone = phone(espresso)) {
            phone.connect(DEVICES.get(0).get(0), DEVICES.get(0).get(1));
            phone.setTimeout(RECEIVE_TIMEOUT_MILLIS);
            download(phone, WARMUP_BYTES);
            for (int i = 0; i < ROUNDS; i++) {
                final long start = System.nanoTime();
                download(phone, ONE_FLOW_BYTES);
                mbits.add(Math.round(mbits(ONE_FLOW_BYTES, System.nanoTime() - start)));
            }

            phone.disconnect();
        }

        return percentile(mbits, 50);
    }

    /**
     * Four devices, each downloading at the same time, the median of {@link #ROUNDS}: every byte
     * over the time from the first start to the last finish.
     */
    private double fourDevices(
            final PerfEspressoProcess espresso) throws Exception {
        final CyclicBarrier barrier = new CyclicBarrier(DEVICES.size());
        final ExecutorService threads = Executors.newFixedThreadPool(DEVICES.size());
        try {
            final List<Future<List<long[]>>> devices = Lists.newArrayList();
            for (final List<String> device : DEVICES) {
                devices.add(threads.submit(() -> downloadRounds(espresso, device, barrier)));
            }

            final List<List<long[]>> spans = Lists.newArrayList();
            for (final Future<List<long[]>> device : devices) {
                spans.add(device.get());
            }

            final List<Long> mbits = Lists.newArrayList();
            for (int round = 0; round < ROUNDS; round++) {
                long first = Long.MAX_VALUE;
                long last = Long.MIN_VALUE;
                for (final List<long[]> device : spans) {
                    first = Math.min(first, device.get(round)[0]);
                    last = Math.max(last, device.get(round)[1]);
                }

                mbits.add(Math.round(mbits(PER_DEVICE_BYTES * DEVICES.size(), last - first)));
            }

            return percentile(mbits, 50);
        } finally {
            threads.shutdownNow();
        }
    }

    /**
     * One device's part in {@link #fourDevices}: when each of its timed downloads started and ended.
     */
    private List<long[]> downloadRounds(
            final PerfEspressoProcess espresso,
            final List<String> device,
            final CyclicBarrier barrier) throws Exception {
        final List<long[]> spans = Lists.newArrayList();
        try (TestIkeInitiator phone = phone(espresso)) {
            phone.connect(device.get(0), device.get(1));
            phone.setTimeout(RECEIVE_TIMEOUT_MILLIS);
            download(phone, WARMUP_BYTES / DEVICES.size());
            for (int i = 0; i < ROUNDS; i++) {
                barrier.await();
                final long start = System.nanoTime();
                download(phone, PER_DEVICE_BYTES);
                spans.add(new long[] {start, System.nanoTime()});
            }

            phone.disconnect();
        }

        return spans;
    }

    /**
     * Downloads {@code bytes} from the {@link PerfDownloadSource} through the gateway's TCP port 53,
     * which the server relays to its DNS upstream, the source.
     */
    private void download(
            final TestIkeInitiator phone,
            final long bytes) throws Exception {
        final TunnelTcpClient flow = new TunnelTcpClient(phone, phone.getVirtualIp(), nextClientPort_.getAndIncrement(),
                AbstractEndToEndTest.GATEWAY, 53);
        flow.connect();
        flow.send(Longs.toByteArray(bytes));
        assertEquals(bytes, flow.drainToFin(), "the whole download");
        // Aborted rather than closed, which would linger to re-ACK a lost FIN.
        flow.reset();
    }

    private static TestIkeInitiator phone(
            final PerfEspressoProcess espresso) throws Exception {
        return new TestIkeInitiator(espresso.getIkeAddress(), espresso.getNatTraversalAddress());
    }

    private static double mbits(
            final long bytes,
            final long nanos) {
        return bytes * Byte.SIZE / (nanos / NANOS_PER_SECOND) / BITS_PER_MBIT;
    }

    /**
     * The {@code percent}th percentile of {@code values}, nearest rank.
     */
    private static long percentile(
            final List<Long> values,
            final int percent) {
        final List<Long> sorted = Lists.newArrayList(values);
        Collections.sort(sorted);
        final int rank = (int) Math.ceil(percent / 100.0 * sorted.size());

        return sorted.get(Math.max(0, rank - 1));
    }

}
