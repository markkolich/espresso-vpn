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

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;

/**
 * A TCP and a UDP echo server on the same loopback port, standing in for the DNS resolver the
 * gateway forwards to: the only upstream a test can reach, since the network stack refuses
 * loopback destinations themselves.
 */
final class EchoServers implements AutoCloseable {

    private final ServerSocket tcp_;
    private final DatagramSocket udp_;

    private EchoServers() throws IOException {
        tcp_ = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        udp_ = new DatagramSocket(new InetSocketAddress("127.0.0.1", tcp_.getLocalPort()));
    }

    /* package */ static EchoServers start() throws IOException {
        final EchoServers echo = new EchoServers();
        Thread.ofPlatform().daemon().start(echo::runTcp);
        Thread.ofPlatform().daemon().start(echo::runUdp);
        return echo;
    }

    /* package */ int getPort() {
        return tcp_.getLocalPort();
    }

    private void runTcp() {
        while (!tcp_.isClosed()) {
            try {
                final Socket socket = tcp_.accept();
                Thread.ofPlatform().daemon().start(() -> echo(socket));
            } catch (final IOException e) {
                // Closed.
            }
        }
    }

    private static void echo(
            final Socket socket) {
        try (socket) {
            final InputStream in = socket.getInputStream();
            final OutputStream out = socket.getOutputStream();
            in.transferTo(out);
        } catch (final IOException e) {
            // The client went away.
        }
    }

    private void runUdp() {
        final byte[] buffer = new byte[2048];
        while (!udp_.isClosed()) {
            try {
                final DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
                udp_.receive(packet);
                udp_.send(new DatagramPacket(packet.getData(), packet.getLength(), packet.getSocketAddress()));
            } catch (final IOException e) {
                // Closed.
            }
        }
    }

    @Override
    public void close() {
        try {
            tcp_.close();
        } catch (final IOException e) {
            // Closing anyway.
        }
        udp_.close();
    }

}
