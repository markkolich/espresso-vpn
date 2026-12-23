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
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * A device that resets its connection has the upstream one reset too. It used to be closed with a
 * FIN, so a socket with upload data the server hadn't taken yet lingered in the kernel as an
 * orphan for about a minute, beyond {@code max-tcp-flows}, until it had sent it all.
 */
public final class ClientResetEndToEndTest extends AbstractEndToEndTest {

    private static final long TIMEOUT_SECONDS = 10L;

    private final CompletableFuture<String> upstreamSaw_;
    private ServerSocket server_;

    public ClientResetEndToEndTest() {
        super("espresso-test.conf");
        upstreamSaw_ = new CompletableFuture<>();
    }

    @Override
    protected Map<String, String> systemProperties() throws IOException {
        server_ = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        Thread.ofPlatform()
                .daemon()
                .start(this::serve);

        return ImmutableMap.of("espresso.network.dns", "127.0.0.1:" + server_.getLocalPort());
    }

    @AfterAll
    public void stopUpstream() throws IOException {
        server_.close();
    }

    @Test
    public void deviceResetsResetTheUpstreamConnectionTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("alice", "alice-test-key-0123456789abcdef");
            final TunnelTcpClient flow = new TunnelTcpClient(phone, phone.getVirtualIp(), 45400, GATEWAY, 53);
            flow.connect();
            flow.send(new byte[] {1});
            flow.reset();

            assertEquals("reset", upstreamSaw_.get(TIMEOUT_SECONDS, TimeUnit.SECONDS), "not a clean close");
        }
    }

    /**
     * Reads the one connection until it ends, and says how.
     */
    private void serve() {
        try (Socket socket = server_.accept(); InputStream in = socket.getInputStream()) {
            int read = 0;
            while (in.read() != -1) {
                read++;
            }

            upstreamSaw_.complete("end of stream after " + read + " bytes");
        } catch (final SocketException e) {
            upstreamSaw_.complete("reset");
        } catch (final IOException e) {
            upstreamSaw_.completeExceptionally(e);
        }
    }

}
