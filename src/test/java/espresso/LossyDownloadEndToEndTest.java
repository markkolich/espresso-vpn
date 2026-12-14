/*
 * Copyright (c) 2026 Mark S. Kolich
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
import com.google.common.collect.Sets;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;

/**
 * A large download from a server much faster than the device, over a link that loses segments,
 * as a phone or laptop on Wi-Fi fetching a video from a server on the LAN: Espresso must recover
 * from every loss and deliver every byte, in order and intact.
 */
public final class LossyDownloadEndToEndTest extends AbstractEndToEndTest {

    private static final int DOWNLOAD_BYTES = 8 * 1024 * 1024;
    // Apple's shift: a 4 MiB window, so plenty is in flight when a segment is lost.
    private static final int CLIENT_SHIFT = 6;
    private static final int RECEIVE_TIMEOUT_MILLIS = 30_000;
    private static final int MIB = 1024 * 1024;
    // Espresso's segments to this client: the test client's MSS.
    private static final int SEGMENT = 1360;

    private static final byte[] CONTENT = pattern(DOWNLOAD_BYTES);

    private ServerSocket server_;

    public LossyDownloadEndToEndTest() {
        super("espresso-test.conf");
    }

    @Override
    protected Map<String, String> systemProperties() throws IOException {
        server_ = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        Thread.ofPlatform().daemon().start(this::serve);

        return ImmutableMap.of("espresso.network.dns", "127.0.0.1:" + server_.getLocalPort());
    }

    @AfterAll
    public void stopDownloadServer() throws IOException {
        server_.close();
    }

    @Test
    public void recoversFromScatteredLossTest() throws Exception {
        download(45100, (arrival, sequence) -> arrival % 50 == 49);
    }

    /**
     * Two bursts, of 30 and 60 segments in a row, as Wi-Fi loses them: the first copy of each
     * segment in two stretches of the download. Not "the next 60 to arrive": once a flow is
     * down to one retransmission per timeout, every arrival is that retransmission, and such a
     * burst would swallow each one in turn (a lost retransmission has its own test below).
     */
    @Test
    public void recoversFromBurstsOfLossTest() throws Exception {
        final int[] start = new int[1];
        final Set<Integer> dropped = Sets.newHashSet();
        download(45101, (arrival, sequence) -> {
            if (arrival == 0) {
                start[0] = sequence;
            }

            final int offset = sequence - start[0];
            final boolean inBurst = (offset >= MIB && offset < MIB + 30 * SEGMENT)
                    || (offset >= 3 * MIB && offset < 3 * MIB + 60 * SEGMENT);
            return inBurst && dropped.add(sequence);
        });
    }

    /**
     * A segment and its fast retransmission are both lost, so only the retransmission timeout
     * can recover: it rewinds to the hole, and the client, which kept everything after it, then
     * acknowledges all of that at once, past where the rewind left off.
     */
    @Test
    public void recoversWhenTheFastRetransmissionIsLostTooTest() throws Exception {
        final int[] hole = new int[1];
        final int[] copiesLost = new int[1];
        download(45102, (arrival, sequence) -> {
            if (arrival == 2_000) {
                hole[0] = sequence;
                copiesLost[0] = 1;
                return true;
            }

            if (copiesLost[0] == 1 && sequence == hole[0]) {
                copiesLost[0]++;
                return true;
            }

            return false;
        });
    }

    private void download(
            final int clientPort,
            final TunnelTcpClient.Loss lost) throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("alice", "alice-test-key-0123456789abcdef");
            phone.setTimeout(RECEIVE_TIMEOUT_MILLIS);
            final TunnelTcpClient flow = new TunnelTcpClient(phone, phone.getVirtualIp(), clientPort, GATEWAY, 53,
                    CLIENT_SHIFT);
            flow.connect();
            assertArrayEquals(CONTENT, flow.readLossy(DOWNLOAD_BYTES, lost));
            flow.reset();
        }
    }

    /**
     * Sends each connection the whole download at once, as fast as loopback goes.
     */
    private void serve() {
        while (!server_.isClosed()) {
            try {
                final Socket socket = server_.accept();
                Thread.ofPlatform().daemon().start(() -> {
                    try (socket) {
                        final OutputStream out = socket.getOutputStream();
                        out.write(CONTENT);
                        out.flush();
                        final InputStream in = socket.getInputStream();
                        in.transferTo(OutputStream.nullOutputStream());
                    } catch (final IOException e) {
                        // The client went away.
                    }
                });
            } catch (final IOException e) {
                // Closed.
            }
        }
    }

    /**
     * Content where every position differs from its neighbours', so data sent at the wrong offset
     * shows.
     */
    private static byte[] pattern(
            final int length) {
        final byte[] bytes = new byte[length];
        for (int i = 0; i < length; i++) {
            bytes[i] = (byte) (i ^ (i >>> 8) ^ (i >>> 16) * 31);
        }

        return bytes;
    }

}
