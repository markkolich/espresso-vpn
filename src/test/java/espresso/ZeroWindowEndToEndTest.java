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
import espresso.engine.net.TcpSegment;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A device that stops reading for a few seconds (its receive window goes to zero, and it drops
 * what still arrives, window probes too), then opens its window again. The download used to sit
 * still for seconds more: a probe the device had dropped was still outstanding, sending went on
 * past it, and the hole waited for a retransmission timeout backed off by every probe. Now it
 * resends from the probe as soon as the window opens.
 */
public final class ZeroWindowEndToEndTest extends AbstractEndToEndTest {

    private static final int DOWNLOAD_BYTES = 1024 * 1024;
    private static final int READ_BEFORE_PAUSE = 20_000;
    // Long enough for several probes, each timeout twice the last.
    private static final long PAUSE_MILLIS = 4_000L;
    private static final long MAX_RESUME_MILLIS = 1_000L;

    private ServerSocket server_;

    public ZeroWindowEndToEndTest() {
        super("espresso-test.conf");
    }

    @Override
    protected Map<String, String> systemProperties() throws IOException {
        server_ = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        Thread.ofPlatform().daemon().start(this::serve);

        return ImmutableMap.of("espresso.network.dns", "127.0.0.1:" + server_.getLocalPort());
    }

    @AfterAll
    public void stopUpstream() throws IOException {
        server_.close();
    }

    @Test
    public void downloadResumesAtOnceWhenTheWindowReopensTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("alice", "alice-test-key-0123456789abcdef");
            final TunnelTcpClient flow = new TunnelTcpClient(phone, phone.getVirtualIp(), 45310, GATEWAY, 53);
            flow.connect();
            flow.read(READ_BEFORE_PAUSE);

            flow.ackWithWindow(0);
            assertTrue(flow.dropFor(PAUSE_MILLIS) > 0, "window probes while the window was zero");

            flow.ackWithWindow(65_535);
            final long reopened = System.nanoTime();
            final int expected = flow.getRcvNxt();
            TcpSegment next = flow.nextDataSegment();
            while (next.sequence() != expected) {
                next = flow.nextDataSegment();
            }

            final long millis = (System.nanoTime() - reopened) / 1_000_000L;
            assertTrue(millis < MAX_RESUME_MILLIS, "the next byte took " + millis + " ms after the window reopened");
            flow.reset();
        }
    }

    /**
     * Sends {@link #DOWNLOAD_BYTES} to each connection, then waits for the device to go away.
     */
    private void serve() {
        while (!server_.isClosed()) {
            try {
                final Socket socket = server_.accept();
                Thread.ofPlatform().daemon().start(() -> {
                    try (socket; OutputStream out = socket.getOutputStream();
                            InputStream in = socket.getInputStream()) {
                        out.write(new byte[DOWNLOAD_BYTES]);
                        in.transferTo(OutputStream.nullOutputStream());
                    } catch (final IOException e) {
                        // The device went away.
                    }
                });
            } catch (final IOException e) {
                return;
            }
        }
    }

}
