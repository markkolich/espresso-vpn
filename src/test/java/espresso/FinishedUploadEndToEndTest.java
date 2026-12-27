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

import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import com.google.common.collect.Lists;
import com.google.common.collect.Queues;
import io.netty.channel.epoll.Epoll;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * A flow both sides finished, the server first, with an upload the server hasn't taken all of
 * yet. Netty fails every write still queued on {@code shutdownOutput()} or {@code close()}: the
 * end of an upload the device had been told arrived, up to a megabyte, was thrown away when its
 * FIN came, and the server saw a clean end. Now the socket's output is shut only once every write
 * is done, and its close 10 s later waits for them too, then closes with a FIN, not a reset,
 * which would throw away what the kernel still holds for a server reading slowly. But a server
 * that never reads used to leave that socket an orphan for about a minute, outside {@code
 * max-tcp-flows}, holding the upload; now the kernel gives up on it 30 s without progress
 * ({@code TCP_USER_TIMEOUT}, epoll only).
 */
public final class FinishedUploadEndToEndTest extends AbstractEndToEndTest {

    /**
     * Far more than the server's receive buffer holds, so most of it waits in Espresso's socket.
     */
    private static final long SMALL_UPLOAD_BYTES = 64 * 1024;

    /**
     * More than the window ever lets through to a server that isn't reading: the window closes
     * once Netty holds a megabyte the kernel couldn't take.
     */
    private static final long LARGE_UPLOAD_BYTES = 32L * 1024 * 1024;
    private static final long QUEUED_BYTES = 1024 * 1024;
    private static final int SERVER_RECEIVE_BUFFER = 4 * 1024;

    /**
     * Past the 10 s a finished flow lingers before its socket is closed.
     */
    private static final long SLOW_READER_DELAY_MILLIS = 15_000L;

    /**
     * Past the 30 s TCP_USER_TIMEOUT, counted from when the server's window closed, but short of
     * the minute an orphan used to linger. Needs Linux 5.11 or later, which counts the timeout from
     * the first unanswered zero-window probe and clamps the probe timer to it: before, the probes
     * backed off past it, to about 51 s.
     */
    private static final long ORPHAN_GONE_MILLIS = 42_000L;
    private static final long TIMEOUT_SECONDS = 30L;

    private final BlockingQueue<Server> servers_;
    private final List<Socket> held_;
    private ServerSocket server_;

    public FinishedUploadEndToEndTest() {
        super("espresso-test.conf");
        servers_ = Queues.newLinkedBlockingQueue();
        held_ = Lists.newCopyOnWriteArrayList();
    }

    @Override
    protected Map<String, String> systemProperties() throws IOException {
        server_ = new ServerSocket();
        // Inherited by every accepted socket: a server that soon takes no more.
        server_.setReceiveBufferSize(SERVER_RECEIVE_BUFFER);
        server_.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 50);
        Thread.ofPlatform()
                .daemon()
                .start(this::accept);

        return ImmutableMap.of("espresso.network.dns", "127.0.0.1:" + server_.getLocalPort());
    }

    @AfterAll
    public void stopUpstream() throws IOException {
        server_.close();
        for (final Socket socket : held_) {
            socket.close();
        }
    }

    @Test
    public void slowlyReadingServersGetTheWholeUploadTest() throws Exception {
        final CompletableFuture<Long> read = new CompletableFuture<>();
        servers_.add(socket -> {
            sleep(SLOW_READER_DELAY_MILLIS);
            read.complete(readToEnd(socket));
        });

        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("alice", "alice-test-key-0123456789abcdef");
            final TunnelTcpClient flow = new TunnelTcpClient(phone, phone.getVirtualIp(), 45500, GATEWAY, 53);
            final long acknowledged = finishAnUpload(flow, LARGE_UPLOAD_BYTES);
            assertTrue(acknowledged > QUEUED_BYTES, "the window closed after " + acknowledged + " bytes");

            assertEquals(acknowledged, read.get(TIMEOUT_SECONDS, TimeUnit.SECONDS), "every byte, then the FIN");
        }
    }

    @Test
    public void serversThatNeverReadLeaveNoOrphanTest() throws Exception {
        assumeTrue(Epoll.isAvailable(), "TCP_USER_TIMEOUT is epoll's, and the sockets are read from /proc");
        servers_.add(held_::add);

        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("alice", "alice-test-key-0123456789abcdef");
            final long started = System.currentTimeMillis();
            finishAnUpload(new TunnelTcpClient(phone, phone.getVirtualIp(), 45501, GATEWAY, 53), SMALL_UPLOAD_BYTES);
            assertTrue(socketsHoldingAnUpload() > 0, "the finished flow's socket, the upload unsent");

            while (socketsHoldingAnUpload() > 0 && System.currentTimeMillis() - started < ORPHAN_GONE_MILLIS) {
                sleep(500L);
            }

            assertEquals(0L, socketsHoldingAnUpload(), "an orphan still holding the upload");
        }
    }

    /**
     * Uploads up to {@code limit} bytes to a server that has already sent its FIN, then sends
     * ours: the flow is finished both ways, and lingers before its socket is closed. Returns how
     * many bytes Espresso acknowledged.
     */
    private static long finishAnUpload(
            final TunnelTcpClient flow,
            final long limit) throws IOException {
        flow.connect();
        final long acknowledged = flow.uploadUntilTheWindowCloses(limit);
        assertTrue(flow.awaitFin(), "the server's FIN");
        flow.close();
        flow.awaitAcknowledged();

        return acknowledged;
    }

    /**
     * Espresso's sockets to the server with data in their send queue, closed or not: what the
     * kernel holds for a server that isn't reading. A socket in TIME_WAIT holds nothing.
     */
    private long socketsHoldingAnUpload() throws IOException {
        // 127.0.0.1, little-endian, and as an IPv4-mapped IPv6 address.
        final String port = String.format(Locale.ROOT, "%04X", server_.getLocalPort());
        final List<String> server = ImmutableList.of("0100007F:" + port,
                "0000000000000000FFFF00000100007F:" + port);
        long sockets = 0L;
        for (final String table : ImmutableList.of("/proc/net/tcp", "/proc/net/tcp6")) {
            final Path path = Path.of(table);
            if (!Files.exists(path)) {
                continue;
            }

            for (final String line : Files.readAllLines(path, StandardCharsets.US_ASCII)) {
                // Fields: sl, local_address, rem_address, st, tx_queue:rx_queue, ..., in hex.
                // Espresso's end has the server remote.
                final String[] fields = line.trim().split("\\s+");
                if (fields.length > 4 && server.contains(fields[2]) && !fields[4].startsWith("00000000:")) {
                    sockets++;
                }
            }
        }

        return sockets;
    }

    private void accept() {
        try {
            while (true) {
                final Socket socket = server_.accept();
                // The server sends its FIN at once, and reads as the test says.
                socket.shutdownOutput();
                final Server server = servers_.take();
                Thread.ofPlatform()
                        .daemon()
                        .start(() -> serve(server, socket));
            }
        } catch (final IOException e) {
            // Closed: the tests are done.
        } catch (final InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static void serve(
            final Server server,
            final Socket socket) {
        try {
            server.serve(socket);
        } catch (final IOException e) {
            // The test sees what's missing.
        }
    }

    private static long readToEnd(
            final Socket socket) throws IOException {
        try (socket; InputStream in = socket.getInputStream()) {
            return in.transferTo(OutputStream.nullOutputStream());
        }
    }

    private static void sleep(
            final long millis) throws IOException {
        try {
            Thread.sleep(millis);
        } catch (final InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted", e);
        }
    }

    /**
     * What the server does with one connection, once it has sent its FIN.
     */
    private interface Server {

        void serve(
                final Socket socket) throws IOException;

    }

}
