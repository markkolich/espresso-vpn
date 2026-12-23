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

import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;

/**
 * A server on loopback that sends each connection as many bytes as it asks for, in its first 8
 * (a big-endian long), as fast as they are taken, then closes: a download whose size the client
 * picks, standing in for a server on the internet.
 */
/* package */ final class PerfDownloadSource implements AutoCloseable {

    private static final int CHUNK = 64 * 1024;

    private final ServerSocket server_;

    private PerfDownloadSource(
            final ServerSocket server) {
        server_ = server;
    }

    /* package */ static PerfDownloadSource start() throws IOException {
        final ServerSocket server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        final PerfDownloadSource source = new PerfDownloadSource(server);
        Thread.ofPlatform()
                .daemon()
                .start(source::serve);

        return source;
    }

    /* package */ InetSocketAddress getAddress() {
        return (InetSocketAddress) server_.getLocalSocketAddress();
    }

    @Override
    public void close() throws IOException {
        server_.close();
    }

    private void serve() {
        while (!server_.isClosed()) {
            try {
                final Socket socket = server_.accept();
                Thread.ofPlatform()
                        .daemon()
                        .start(() -> send(socket));
            } catch (final IOException e) {
                // Closed.
                return;
            }
        }
    }

    private static void send(
            final Socket socket) {
        final byte[] chunk = new byte[CHUNK];
        try (socket; OutputStream out = socket.getOutputStream()) {
            long left = new DataInputStream(socket.getInputStream()).readLong();
            while (left > 0L) {
                final int length = (int) Math.min(CHUNK, left);
                out.write(chunk, 0, length);
                left -= length;
            }
        } catch (final IOException e) {
            // The client went away.
        }
    }

}
