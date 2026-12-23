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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;

/**
 * A server that sends everything and closes at once, before the device's ACK completes the
 * handshake: a banner, or a short response to a request that rode in the SYN. Under epoll the
 * data and the FIN were read while the flow waited for that ACK, and once it came nothing sent
 * them: the device waited for ever.
 *
 * <p>Only epoll reads before the flow asks: on macOS (NIO) this passes either way, so run it in a
 * Linux container too (see CLAUDE.md).
 */
public final class EarlyServerCloseEndToEndTest extends AbstractEndToEndTest {

    private static final byte[] CONTENT = "220 foobar.example.com ready\r\n".repeat(100).getBytes();
    private static final long HANDSHAKE_ACK_DELAY_MILLIS = 300L;

    private ServerSocket server_;

    public EarlyServerCloseEndToEndTest() {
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
    public void dataAndFinBeforeTheHandshakeAckStillReachTheDeviceTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("alice", "alice-test-key-0123456789abcdef");
            final TunnelTcpClient flow = new TunnelTcpClient(phone, phone.getVirtualIp(), 45300, GATEWAY, 53);
            flow.connectAckingAfter(HANDSHAKE_ACK_DELAY_MILLIS);

            assertArrayEquals(CONTENT, flow.readToFin(), "every byte, then the FIN");
            flow.reset();
        }
    }

    /**
     * Sends {@link #CONTENT} to each connection as soon as it is accepted, then closes.
     */
    private void serve() {
        while (!server_.isClosed()) {
            try (Socket socket = server_.accept(); OutputStream out = socket.getOutputStream()) {
                out.write(CONTENT);
            } catch (final IOException e) {
                // Closed, or the device went away.
            }
        }
    }

}
