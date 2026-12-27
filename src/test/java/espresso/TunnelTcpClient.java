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

import com.google.common.collect.Maps;
import espresso.engine.crypto.Bytes;
import espresso.engine.net.Ipv4;
import espresso.engine.net.TcpSegment;

import javax.annotation.Nullable;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.Iterator;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Just enough of a TCP client, speaking through the tunnel, to drive the server's
 * userspace TCP endpoint: in-order data only, an ACK for every segment.
 */
public final class TunnelTcpClient {

    private final TestIkeInitiator phone_;
    private final int client_;
    private final int clientPort_;
    private final int server_;
    private final int serverPort_;

    private final int windowScale_;
    private int mss_;

    private int sndNxt_;
    private TcpSegment synAck_;
    private int rcvNxt_;
    private boolean finReceived_;

    public TunnelTcpClient(
            final TestIkeInitiator phone,
            final int client,
            final int clientPort,
            final int server,
            final int serverPort) {
        this(phone, client, clientPort, server, serverPort, -1);
    }

    /**
     * A client that offers the Window Scale option with shift {@code windowScale}, or none if -1.
     */
    /* package */ TunnelTcpClient(
            final TestIkeInitiator phone,
            final int client,
            final int clientPort,
            final int server,
            final int serverPort,
            final int windowScale) {
        mss_ = 1360;
        sndNxt_ = Bytes.randomInt();

        phone_ = phone;
        client_ = client;
        clientPort_ = clientPort;
        server_ = server;
        serverPort_ = serverPort;
        windowScale_ = windowScale;
    }

    /**
     * Sets the MSS option the SYN offers.
     */
    /* package */ TunnelTcpClient withMss(
            final int mss) {
        mss_ = mss;
        return this;
    }

    public void connect() throws IOException {
        connectAckingAfter(0L);
    }

    /**
     * As {@link #connect()}, waiting {@code millis} between the SYN-ACK and the ACK that completes
     * the handshake, as a client on a slow link would.
     */
    /* package */ void connectAckingAfter(
            final long millis) throws IOException {
        sendSyn();
        sndNxt_++;
        final TcpSegment synAck = next();
        if (synAck.has(TcpSegment.RST) || !synAck.has(TcpSegment.SYN) || synAck.acknowledgment() != sndNxt_) {
            throw new IOException("Connection refused");
        }

        assertTrue(synAck.mss() > 0, "SYN-ACK must carry an MSS option");
        rcvNxt_ = synAck.sequence() + 1;
        synAck_ = synAck;
        sleep(millis);
        sendSegment(TcpSegment.ACK, new byte[0], -1);
    }

    public void send(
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
     * Which arriving data segments a lossy link throws away.
     */
    /* package */ interface Loss {

        boolean lost(
                final int arrival,
                final int sequence);

    }

    /**
     * Reads {@code length} bytes as a phone on a lossy link would: segments chosen by
     * {@code lost} (given each data segment's arrival count and sequence) are thrown away as if never
     * received, segments that arrive out of order are kept until the hole is filled, and every
     * segment is acknowledged, out-of-order ones with a duplicate ACK, as real TCP does.
     */
    /* package */ byte[] readLossy(
            final int length,
            final Loss lost) throws IOException {
        final ByteArrayOutputStream received = new ByteArrayOutputStream();
        // Received but not yet in order, by sequence number.
        final Map<Integer, byte[]> held = Maps.newHashMap();
        int arrivals = 0;
        while (received.size() < length) {
            final TcpSegment segment = next();
            if (segment.payload().length == 0 || lost.lost(arrivals++, segment.sequence())) {
                continue;
            }

            held.put(segment.sequence(), segment.payload());
            boolean progressed = true;
            while (progressed) {
                progressed = false;
                for (final Iterator<Map.Entry<Integer, byte[]>> it = held.entrySet().iterator(); it.hasNext();) {
                    final Map.Entry<Integer, byte[]> next = it.next();
                    final int start = next.getKey() - rcvNxt_;
                    final int end = start + next.getValue().length;
                    if (end <= 0) {
                        it.remove();
                    } else if (start <= 0) {
                        received.write(next.getValue(), -start, end);
                        rcvNxt_ += end;
                        it.remove();
                        progressed = true;
                    }
                }
            }

            sendSegment(TcpSegment.ACK, new byte[0], -1);
        }

        return received.toByteArray();
    }

    /**
     * Aborts the connection with a RST.
     */
    public void reset() throws IOException {
        sendSegment(TcpSegment.RST | TcpSegment.ACK, new byte[0], -1);
    }

    /* package */ void close() throws IOException {
        sendSegment(TcpSegment.FIN | TcpSegment.ACK, new byte[0], -1);
        sndNxt_++;
    }

    /**
     * Reads everything the server sends until it closes its side, e.g. an HTTP response with
     * {@code Connection: close}.
     */
    /* package */ byte[] readToFin() throws IOException {
        return readToFinSlowly(0);
    }

    /**
     * As {@link #readToFin()}, as a device slower than the server: a millisecond's pause after every
     * {@code segmentsPerPause} data segments taken in order, or none if 0.
     */
    /* package */ byte[] readToFinSlowly(
            final int segmentsPerPause) throws IOException {
        final ByteArrayOutputStream received = new ByteArrayOutputStream();
        receiveToFin(segmentsPerPause, received);

        return received.toByteArray();
    }

    /**
     * As {@link #readToFin()}, keeping nothing: how many bytes came before the FIN. For downloads
     * too large to hold.
     */
    public long drainToFin() throws IOException {
        return receiveToFin(0, null);
    }

    /* package */ boolean awaitFin() throws IOException {
        while (!finReceived_) {
            takeFin(next());
        }

        return true;
    }

    /**
     * Takes segments until the server has acknowledged everything sent, a FIN too, acknowledging
     * the server's FIN if one comes (a server that sends no data).
     */
    /* package */ void awaitAcknowledged() throws IOException {
        while (true) {
            final TcpSegment segment = next();
            takeFin(segment);
            if (segment.has(TcpSegment.ACK) && segment.acknowledgment() == sndNxt_) {
                return;
            }
        }
    }

    /**
     * Uploads up to {@code limit} bytes a segment at a time, each once the last was acknowledged (a
     * window update sent before it isn't), until the window can't take a whole one: how many went.
     */
    /* package */ long uploadUntilTheWindowCloses(
            final long limit) throws IOException {
        final byte[] chunk = new byte[1000];
        long acknowledged = 0L;
        int took = chunk.length;
        int window = chunk.length;
        while (acknowledged < limit && took == chunk.length && window >= chunk.length) {
            sendSegment(TcpSegment.ACK | TcpSegment.PSH, chunk, -1);
            TcpSegment ack = next();
            takeFin(ack);
            while (!ack.has(TcpSegment.ACK) || (ack.acknowledgment() == sndNxt_ && ack.window() >= chunk.length)) {
                ack = next();
                takeFin(ack);
            }

            took = ack.acknowledgment() - sndNxt_;
            window = ack.window();
            sndNxt_ += took;
            acknowledged += took;
        }

        return acknowledged;
    }

    /**
     * Sends one segment {@code offset} bytes away from where our data stream really is, e.g. to
     * test sequence number handling, without moving it.
     */
    /* package */ void sendAt(
            final int offset,
            final int flags,
            final byte[] payload) throws IOException {
        phone_.sendPacket(TcpSegment.build(toServer(-1, -1), sndNxt_ + offset, rcvNxt_, flags, 65_535, payload, 1));
    }

    /**
     * The next segment for this connection that carries data, without acknowledging it.
     */
    /* package */ TcpSegment nextDataSegment() throws IOException {
        while (true) {
            final TcpSegment segment = next();
            if (segment.payload().length > 0) {
                return segment;
            }
        }
    }

    /* package */ TcpSegment getSynAck() {
        return synAck_;
    }

    /**
     * Where the next in-order byte from the server goes.
     */
    /* package */ int getRcvNxt() {
        return rcvNxt_;
    }

    /**
     * Takes in nothing for {@code millis}, acknowledging nothing, as a client whose receive
     * buffer is full drops what still arrives, window probes too. Returns how many segments came.
     */
    /* package */ int dropFor(
            final long millis) throws IOException {
        int segments = 0;
        final long deadline = System.currentTimeMillis() + millis;
        while (true) {
            final long left = deadline - System.currentTimeMillis();
            if (left <= 0L) {
                return segments;
            }

            phone_.setTimeout((int) left);
            try {
                next();
                segments++;
            } catch (final IOException e) {
                // Quiet until the deadline.
            } finally {
                phone_.setTimeout(5_000);
            }
        }
    }

    /**
     * Takes in-order data until {@code quietMillis} pass without any, without acknowledging it.
     */
    /* package */ Collected collect(
            final int quietMillis) throws IOException {
        long bytes = 0L;
        TcpSegment last = null;
        phone_.setTimeout(quietMillis);
        try {
            while (true) {
                final TcpSegment segment = next();
                last = segment;
                if (segment.payload().length > 0 && segment.sequence() == rcvNxt_) {
                    rcvNxt_ += segment.payload().length;
                    bytes += segment.payload().length;
                }
            }
        } catch (final IOException e) {
            // Quiet: done.
        } finally {
            phone_.setTimeout(5_000);
        }

        return new Collected(bytes, last);
    }

    /**
     * Acknowledges everything received so far, advertising {@code windowField} (scaled by our
     * shift, if any).
     */
    /* package */ void ackWithWindow(
            final int windowField) throws IOException {
        phone_.sendPacket(TcpSegment.build(toServer(-1, -1), sndNxt_, rcvNxt_, TcpSegment.ACK, windowField, new byte[0],
                1));
    }

    private long receiveToFin(
            final int segmentsPerPause,
            @Nullable final ByteArrayOutputStream received) throws IOException {
        long bytes = 0L;
        int segments = 0;
        while (!finReceived_) {
            final TcpSegment segment = next();
            if (segment.payload().length > 0 && segment.sequence() == rcvNxt_) {
                if (received != null) {
                    received.writeBytes(segment.payload());
                }

                bytes += segment.payload().length;
                rcvNxt_ += segment.payload().length;
                if (segmentsPerPause > 0 && ++segments % segmentsPerPause == 0) {
                    pause();
                }
            }

            if (segment.has(TcpSegment.FIN) && segment.sequence() + segment.payload().length == rcvNxt_) {
                rcvNxt_++;
                finReceived_ = true;
            }

            if (segment.payload().length > 0 || segment.has(TcpSegment.FIN)) {
                sendSegment(TcpSegment.ACK, new byte[0], -1);
            }
        }

        return bytes;
    }

    private static void pause() throws IOException {
        sleep(1L);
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
     * What {@link #collect} saw.
     *
     * <p>{@code bytes}: the in-order bytes received. {@code last}: the last segment seen, or null.
     */
    /* package */ record Collected(
            long bytes,
            @Nullable TcpSegment last) {

    }

    private void sendSyn() throws IOException {
        phone_.sendPacket(TcpSegment.build(toServer(mss_, windowScale_), sndNxt_, 0, TcpSegment.SYN, 65_535, 0, null,
                1));
    }

    /**
     * Acknowledges the server's FIN, the first time it comes (a server that sends no data).
     */
    private void takeFin(
            final TcpSegment segment) throws IOException {
        if (segment.has(TcpSegment.FIN) && !finReceived_) {
            rcvNxt_ = segment.sequence() + segment.payload().length + 1;
            finReceived_ = true;
            sendSegment(TcpSegment.ACK, new byte[0], -1);
        }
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
        phone_.sendPacket(TcpSegment.build(toServer(mss, -1), sndNxt_, rcvNxt_, flags, 65_535, payload, 1));
    }

    private TcpSegment.Template toServer(
            final int mss,
            final int windowScale) {
        return new TcpSegment.Template(client_, clientPort_, server_, serverPort_, mss, windowScale);
    }

}
