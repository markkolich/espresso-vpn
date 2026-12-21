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

package espresso;

import com.google.common.collect.ImmutableMap;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Downloads from a server faster than the device, which closes its side once it has sent
 * everything, as each of fast.com's downloads does. The server's FIN arrives while the flow's
 * send buffer is full, and Netty's epoll transport then reads the socket to the end whatever the
 * buffer budget: a byte at a time once the flow has no allowance left. Taking each of those bytes
 * in once regrew the send buffer by that byte, copying up to a megabyte per byte, and kept the
 * loop that carries every device's traffic busy for minutes.
 *
 * <p>Only epoll reads past the budget: on macOS (NIO) this passes either way, so run it in a
 * Linux container too (see CLAUDE.md).
 */
public final class ServerCloseEndToEndTest extends AbstractEndToEndTest {

    private static final int DOWNLOAD_BYTES = 16 * 1024 * 1024;
    private static final long BUDGET_PER_DEVICE = 4 * 1024 * 1024;
    // The device takes a millisecond's pause every 16 segments: about 20 MB/s, far slower than
    // the server on loopback, so the send buffer stays full.
    private static final int SEGMENTS_PER_PAUSE = 16;
    private static final int RECEIVE_TIMEOUT_MILLIS = 30_000;
    // The status API answers from the loop, so a busy loop shows here.
    private static final long STATUS_POLL_MILLIS = 100L;
    private static final long MAX_STATUS_MILLIS = 2_000L;
    private static final byte[] CONTENT = pattern(DOWNLOAD_BYTES);

    private ServerSocket server_;

    public ServerCloseEndToEndTest() {
        super("espresso-test.conf");
    }

    @Override
    protected Map<String, String> systemProperties() throws IOException {
        server_ = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        Thread.ofPlatform().daemon().start(this::serve);

        return ImmutableMap.of(
                "espresso.network.dns", "127.0.0.1:" + server_.getLocalPort(),
                "espresso.network.max-buffered-bytes-per-device", String.valueOf(BUDGET_PER_DEVICE));
    }

    @AfterAll
    public void stopDownloadServer() throws IOException {
        server_.close();
    }

    @Test
    public void serverClosingOnAFullBufferKeepsTheLoopResponsiveTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("alice", "alice-test-key-0123456789abcdef");
            phone.setTimeout(RECEIVE_TIMEOUT_MILLIS);
            final AtomicBoolean done = new AtomicBoolean();
            final AtomicLong slowestStatus = new AtomicLong();
            final Thread watcher = Thread.ofPlatform().daemon().start(() -> watchStatus(done, slowestStatus));
            final byte[] received;
            try {
                final TunnelTcpClient flow = new TunnelTcpClient(phone, phone.getVirtualIp(), 45200, GATEWAY, 53);
                flow.connect();
                received = flow.readToFinSlowly(SEGMENTS_PER_PAUSE);
                // Aborted rather than closed, which would linger 10 s to re-ACK a lost FIN.
                flow.reset();
            } finally {
                done.set(true);
                watcher.join();
            }

            assertArrayEquals(CONTENT, received, "every byte, in order");
            assertTrue(slowestStatus.get() < MAX_STATUS_MILLIS,
                    "the status API took " + slowestStatus.get() + " ms: the loop was busy");

            // Once gone, the flow's buffer is released and nothing is left charged.
            final long deadline = System.currentTimeMillis() + 5_000L;
            while (stats().path("tcpFlows").asInt() > 0 && System.currentTimeMillis() < deadline) {
                Thread.sleep(25L);
            }

            assertEquals(0, stats().path("tcpFlows").asInt());
            assertEquals(0L, stats().path("bufferedBytes").asLong());
        }
    }

    /**
     * Times the status API every {@link #STATUS_POLL_MILLIS} until {@code done}, keeping the
     * slowest; a failed call counts as never answering.
     */
    private void watchStatus(
            final AtomicBoolean done,
            final AtomicLong slowest) {
        while (!done.get()) {
            final long start = System.nanoTime();
            long millis;
            try {
                millis = get("/status").statusCode() == 200 ? (System.nanoTime() - start) / 1_000_000L : Long.MAX_VALUE;
            } catch (final Exception e) {
                millis = Long.MAX_VALUE;
            }

            slowest.accumulateAndGet(millis, Math::max);
            try {
                Thread.sleep(STATUS_POLL_MILLIS);
            } catch (final InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }

    private com.fasterxml.jackson.databind.JsonNode stats() throws Exception {
        return getJson("/status").path("ike").path("stats");
    }

    /**
     * Sends {@link #CONTENT} to each connection as fast as it is taken, then closes.
     */
    private void serve() {
        while (!server_.isClosed()) {
            try {
                final Socket socket = server_.accept();
                Thread.ofPlatform().daemon().start(() -> {
                    try (socket; OutputStream out = socket.getOutputStream()) {
                        out.write(CONTENT);
                    } catch (final IOException e) {
                        // The device went away.
                    }
                });
            } catch (final IOException e) {
                return;
            }
        }
    }

    private static byte[] pattern(
            final int length) {
        final byte[] bytes = new byte[length];
        for (int i = 0; i < length; i++) {
            bytes[i] = (byte) (i ^ (i >>> 8) ^ (i >>> 16) * 31);
        }

        return bytes;
    }

}
