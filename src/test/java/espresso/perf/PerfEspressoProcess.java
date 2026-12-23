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

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.common.collect.ImmutableList;
import com.google.common.collect.Lists;
import com.google.common.hash.HashCode;
import com.google.common.hash.Hashing;
import com.google.common.io.MoreFiles;
import com.google.common.net.HostAndPort;
import com.google.common.net.HttpHeaders;
import espresso.AbstractEndToEndTest;

import javax.annotation.Nullable;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * A built Espresso JAR, run as its own process the way the service unit runs it, with the same JVM
 * flags, so any build can be measured, not only the one in this tree. Its IKE ports are discovered
 * from the status API, as the end-to-end tests do.
 */
/* package */ final class PerfEspressoProcess implements AutoCloseable {

    /**
     * As in tools/espresso.service.
     */
    private static final List<String> JVM_FLAGS = ImmutableList.of("--enable-native-access=ALL-UNNAMED",
            "--sun-misc-unsafe-memory-access=allow", "-Xms64m", "-Xmx256m", "-XX:+ExitOnOutOfMemoryError",
            "-XX:G1HeapRegionSize=4m");

    private static final long START_TIMEOUT_MILLIS = 60_000L;
    private static final long STOP_TIMEOUT_SECONDS = 10L;
    private static final long POLL_MILLIS = 250L;
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final HttpClient HTTP = HttpClient.newHttpClient();

    private final Process process_;
    private final String statusUri_;
    private final String sha256_;
    private InetSocketAddress ikeAddress_;
    private InetSocketAddress natTraversalAddress_;

    private PerfEspressoProcess(
            final Process process,
            final String statusUri,
            final String sha256) {
        process_ = process;
        statusUri_ = statusUri;
        sha256_ = sha256;
    }

    /**
     * Starts {@code jar} with {@code config}, its DNS upstream (and so its gateway's TCP port 53) at
     * {@code dnsUpstream}, logging to {@code log}, and waits until it answers.
     */
    /* package */ static PerfEspressoProcess start(
            final Path jar,
            final Path config,
            final InetSocketAddress dnsUpstream,
            final Path log) throws Exception {
        final int httpPort = freePort();
        final ProcessHandle.Info self = ProcessHandle.current().info();
        final List<String> command = Lists.newArrayList();
        command.add(self.command().orElse("java"));
        command.addAll(JVM_FLAGS);
        command.add("-Dconfig.file=" + config);
        command.add("-Despresso.network.dns=127.0.0.1:" + dnsUpstream.getPort());
        command.addAll(ImmutableList.of("-jar", jar.toString(), "--host", "127.0.0.1", "--port",
                String.valueOf(httpPort)));
        Files.createDirectories(log.getParent());
        final Process process = new ProcessBuilder(command)
                .redirectErrorStream(true)
                .redirectOutput(log.toFile())
                .start();
        final HashCode sha256 = MoreFiles.asByteSource(jar).hash(Hashing.sha256());
        final PerfEspressoProcess espresso = new PerfEspressoProcess(process,
                "http://127.0.0.1:" + httpPort + "/espresso/api/v1/status", sha256.toString());
        try {
            espresso.awaitStarted();
        } catch (final Exception e) {
            espresso.close();
            throw e;
        }

        return espresso;
    }

    /* package */ InetSocketAddress getIkeAddress() {
        return ikeAddress_;
    }

    /* package */ InetSocketAddress getNatTraversalAddress() {
        return natTraversalAddress_;
    }

    /* package */ String getSha256() {
        return sha256_;
    }

    /**
     * Stops the process: SIGTERM, as systemd would, then SIGKILL if it hasn't gone in 10 seconds.
     */
    @Override
    public void close() throws IOException {
        process_.destroy();
        try {
            if (!process_.waitFor(STOP_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                process_.destroyForcibly();
                process_.waitFor(STOP_TIMEOUT_SECONDS, TimeUnit.SECONDS);
            }
        } catch (final InterruptedException e) {
            process_.destroyForcibly();
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted stopping Espresso", e);
        }
    }

    private void awaitStarted() throws Exception {
        final long deadline = System.currentTimeMillis() + START_TIMEOUT_MILLIS;
        while (System.currentTimeMillis() < deadline) {
            if (!process_.isAlive()) {
                throw new IOException("Espresso exited with " + process_.exitValue() + "; see its log");
            }

            final JsonNode status = status();
            if (status != null) {
                final JsonNode ike = status.path("ike");
                final String listen = ike.path("listenAddress").asText();
                final String natTraversal = ike.path("natTraversalListenAddress").asText();
                ikeAddress_ = address(listen);
                natTraversalAddress_ = address(natTraversal);
                return;
            }

            Thread.sleep(POLL_MILLIS);
        }

        throw new IOException("Espresso didn't answer within " + START_TIMEOUT_MILLIS + " ms; see its log");
    }

    /**
     * The status API's answer, or null until it gives one.
     */
    @Nullable
    private JsonNode status() throws InterruptedException {
        final HttpRequest request = HttpRequest.newBuilder(URI.create(statusUri_))
                .header(HttpHeaders.AUTHORIZATION, AbstractEndToEndTest.AUTHORIZATION)
                .build();
        try {
            final HttpResponse<String> response = HTTP.send(request, HttpResponse.BodyHandlers.ofString());
            return response.statusCode() == 200 ? MAPPER.readTree(response.body()) : null;
        } catch (final IOException e) {
            return null;
        }
    }

    /**
     * Parses {@link InetSocketAddress#toString()}, as the status API gives it: "hostname/literal:port",
     * the hostname part possibly empty.
     */
    private static InetSocketAddress address(
            final String address) {
        final HostAndPort hostAndPort = HostAndPort.fromString(address.substring(address.indexOf('/') + 1));

        return new InetSocketAddress(hostAndPort.getHost(), hostAndPort.getPort());
    }

    private static int freePort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }

}
