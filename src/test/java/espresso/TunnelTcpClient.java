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

import espresso.crypto.Bytes;
import espresso.net.Ipv4;
import espresso.net.TcpSegment;

import java.io.ByteArrayOutputStream;
import java.io.IOException;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Just enough of a TCP client, speaking through the tunnel, to drive the server's
 * userspace TCP endpoint: in-order data only, an ACK for every segment.
 */
final class TunnelTcpClient {

    private final TestIkeInitiator phone_;
    private final int client_;
    private final int clientPort_;
    private final int server_;
    private final int serverPort_;

    private int sndNxt_ = Bytes.randomInt();
    private int rcvNxt_;
    private boolean finReceived_;

    /* package */ TunnelTcpClient(
            final TestIkeInitiator phone,
            final int client,
            final int clientPort,
            final int server,
            final int serverPort) {
        phone_ = phone;
        client_ = client;
        clientPort_ = clientPort;
        server_ = server;
        serverPort_ = serverPort;
    }

    /* package */ void connect() throws IOException {
        sendSegment(TcpSegment.SYN, new byte[0], 1360);
        sndNxt_++;
        final TcpSegment synAck = next();
        if (synAck.has(TcpSegment.RST) || !synAck.has(TcpSegment.SYN) || synAck.acknowledgment() != sndNxt_) {
            throw new IOException("Connection refused");
        }
        assertTrue(synAck.mss() > 0, "SYN-ACK must carry an MSS option");
        rcvNxt_ = synAck.sequence() + 1;
        sendSegment(TcpSegment.ACK, new byte[0], -1);
    }

    /* package */ void send(
            final byte[] data) throws IOException {
        for (int offset = 0; offset < data.length; offset += 1000) {
            final byte[] chunk = Bytes.slice(data, offset, Math.min(1000, data.length - offset));
            sendSegment(TcpSegment.ACK | TcpSegment.PSH, chunk, -1);
            sndNxt_ += chunk.length;
        }
    }

    /* package */ byte[] read(
            final int length) throws IOException {
        final ByteArrayOutputStream received = new ByteArrayOutputStream();
        while (received.size() < length) {
            final TcpSegment segment = next();
            if (segment.payload().length > 0 && segment.sequence() == rcvNxt_) {
                received.writeBytes(segment.payload());
                rcvNxt_ += segment.payload().length;
            }
            if (segment.has(TcpSegment.FIN) && segment.sequence() + segment.payload().length == rcvNxt_) {
                rcvNxt_++;
                finReceived_ = true;
            }
            if (segment.payload().length > 0 || segment.has(TcpSegment.FIN)) {
                sendSegment(TcpSegment.ACK, new byte[0], -1);
            }
        }
        return received.toByteArray();
    }

    /**
     * Aborts the connection with a RST.
     */
    /* package */ void reset() throws IOException {
        sendSegment(TcpSegment.RST | TcpSegment.ACK, new byte[0], -1);
    }

    /* package */ void close() throws IOException {
        sendSegment(TcpSegment.FIN | TcpSegment.ACK, new byte[0], -1);
        sndNxt_++;
    }

    /* package */ boolean awaitFin() throws IOException {
        while (!finReceived_) {
            final TcpSegment segment = next();
            if (segment.has(TcpSegment.FIN)) {
                rcvNxt_ = segment.sequence() + segment.payload().length + 1;
                finReceived_ = true;
                sendSegment(TcpSegment.ACK, new byte[0], -1);
            }
        }
        return true;
    }

    private TcpSegment next() throws IOException {
        while (true) {
            final byte[] packet = phone_.receivePacket();
            final Ipv4.Header ip = Ipv4.parseHeader(packet);
            if (ip.protocol() != Ipv4.PROTOCOL_TCP) {
                continue;
            }
            final TcpSegment segment = TcpSegment.parse(packet, ip);
            if (segment.destinationPort() == clientPort_) {
                return segment;
            }
        }
    }

    private void sendSegment(
            final int flags,
            final byte[] payload,
            final int mss) throws IOException {
        phone_.sendPacket(TcpSegment.build(client_, clientPort_, server_, serverPort_, sndNxt_, rcvNxt_, flags,
                65_535, mss, payload, 1));
    }

}
