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
import com.google.common.primitives.Ints;
import espresso.engine.crypto.Bytes;
import espresso.engine.ike.Payload;
import espresso.engine.ike.PayloadType;
import espresso.engine.ike.payload.NotifyPayload;
import espresso.engine.ike.payload.SaPayload;
import espresso.engine.ike.payload.SaPayload.Proposal;
import espresso.engine.ike.payload.TsPayload;
import espresso.engine.ike.sa.ChildSa;
import espresso.engine.ike.sa.ChildSuite;
import espresso.engine.ike.sa.IkeSuite;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.util.Arrays;

import static com.google.common.primitives.Bytes.concat;

/**
 * The UDP side of a test IKE peer ({@link TestIkeInitiator}): its socket, raw IKE messages to and
 * from the server, from it or from elsewhere, and ESP through its current Child SA.
 */
abstract class AbstractTestIkePeer implements AutoCloseable {

    private static final int TIMEOUT_MILLIS = 5_000;
    /* package */ static final int MARKER = 4;

    private DatagramSocket socket_;
    private final InetSocketAddress ikeAddress_;
    private final InetSocketAddress natTraversalAddress_;

    // The current Child SA, which ESP goes through.
    private ChildSa child_;

    /* package */ AbstractTestIkePeer(
            final InetSocketAddress ikeAddress,
            final InetSocketAddress natTraversalAddress) throws IOException {
        socket_ = new DatagramSocket(new InetSocketAddress("127.0.0.1", 0));
        socket_.setSoTimeout(TIMEOUT_MILLIS);
        ikeAddress_ = ikeAddress;
        natTraversalAddress_ = natTraversalAddress;
    }

    /* package */ int getLocalPort() {
        return socket_.getLocalPort();
    }

    public void setTimeout(
            final int timeoutMillis) throws IOException {
        socket_.setSoTimeout(timeoutMillis);
    }

    /**
     * Moves to a new local port, as a phone does when it switches networks (or a NAT rebinds):
     * the old socket is closed and everything continues from the new one.
     */
    /* package */ void moveToNewPort() throws IOException {
        final DatagramSocket moved = new DatagramSocket(new InetSocketAddress("127.0.0.1", 0));
        moved.setSoTimeout(socket_.getSoTimeout());
        socket_.close();
        socket_ = moved;
    }

    /**
     * An ESP packet for our Child SA's SPI whose contents are garbage, as an attacker who knows
     * the SPI (it is sent in the clear) but not the keys could send.
     */
    /* package */ byte[] forgedEsp() {
        return forgedEsp(64);
    }

    /**
     * As {@link #forgedEsp()}, with {@code length} bytes of garbage after the SPI and sequence
     * number.
     */
    /* package */ byte[] forgedEsp(
            final int length) {
        return concat(Ints.toByteArray(child_.getOutboundSpi()), Ints.toByteArray(1_000_000),
                Bytes.random(length));
    }

    /**
     * Sends from a throwaway socket at a different address, e.g. to forge packets.
     */
    /* package */ void sendFromElsewhere(
            final byte[] datagram) throws IOException {
        sendFromPort(0, datagram);
    }

    /**
     * Sends from a throwaway socket on {@code port}, e.g. one the client moved away from.
     */
    /* package */ void sendFromPort(
            final int port,
            final byte[] datagram) throws IOException {
        try (DatagramSocket other = new DatagramSocket(new InetSocketAddress("127.0.0.1", port))) {
            other.send(new DatagramPacket(datagram, datagram.length, natTraversalAddress_));
        }
    }

    /**
     * Sends an IKE message to the NAT-T port from a throwaway socket at a different address, as a
     * client whose NAT mapping changed would, and returns the answer to it there (without its
     * non-ESP marker).
     */
    /* package */ byte[] exchangeFromElsewhere(
            final byte[] message) throws IOException {
        try (DatagramSocket other = new DatagramSocket(new InetSocketAddress("127.0.0.1", 0))) {
            other.setSoTimeout(socket_.getSoTimeout());
            final byte[] datagram = concat(new byte[MARKER], message);
            other.send(new DatagramPacket(datagram, datagram.length, natTraversalAddress_));
            final byte[] buffer = new byte[65_535];
            final DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
            try {
                other.receive(packet);
            } catch (final SocketTimeoutException e) {
                throw new IOException("Timed out waiting for the server", e);
            }

            return Arrays.copyOfRange(buffer, MARKER, packet.getLength());
        }
    }

    /**
     * Sends a datagram to the NAT-T port behind a non-ESP marker, as an IKE message, without
     * waiting for an answer.
     */
    /* package */ void sendRawIke(
            final byte[] message) throws IOException {
        send(concat(new byte[MARKER], message), natTraversalAddress_);
    }

    /**
     * Sends one raw datagram to the IKE port and does not wait for an answer.
     */
    /* package */ void sendRaw(
            final byte[] datagram) throws IOException {
        send(datagram, ikeAddress_);
    }

    /* package */ int childInboundSpi() {
        return child_.getInboundSpi();
    }

    /**
     * Sends a raw request and returns the raw response, for retransmission tests.
     */
    /* package */ byte[] exchange(
            final byte[] message,
            final InetSocketAddress to,
            final boolean natTraversal) throws IOException {
        send(natTraversal ? concat(new byte[MARKER], message) : message, to);
        while (true) {
            final byte[] datagram = receive();
            if (natTraversal) {
                if (datagram.length > MARKER && ByteBuffer.wrap(datagram).getInt() == 0) {
                    return Arrays.copyOfRange(datagram, MARKER, datagram.length);
                }
            } else {
                return datagram;
            }
        }
    }

    /**
     * Waits for the next IKE message on the NAT-T port, without its non-ESP marker.
     */
    /* package */ byte[] receiveIke() throws IOException {
        while (true) {
            final byte[] datagram = receive();
            if (datagram.length > MARKER && ByteBuffer.wrap(datagram).getInt() == 0) {
                return Arrays.copyOfRange(datagram, MARKER, datagram.length);
            }
        }
    }

    /* package */ void sendPacket(
            final byte[] ipPacket) throws IOException {
        send(child_.seal(ipPacket), natTraversalAddress_);
    }

    /**
     * Seals an IPv4 packet into ESP without sending it, e.g. to send packets out of order.
     */
    /* package */ byte[] seal(
            final byte[] ipPacket) {
        return child_.seal(ipPacket);
    }

    /* package */ void sendEsp(
            final byte[] esp) throws IOException {
        send(esp, natTraversalAddress_);
    }

    /**
     * Waits for the next IPv4 packet through the tunnel, skipping anything else.
     */
    /* package */ byte[] receivePacket() throws IOException {
        while (true) {
            final byte[] datagram = receive();
            if (datagram.length <= MARKER || ByteBuffer.wrap(datagram).getInt() == 0) {
                continue;
            }

            final ChildSa.Opened opened = child_.open(datagram, datagram.length);
            if (opened != null && opened.content() == ChildSa.Content.IPV4) {
                return opened.packet();
            }
        }
    }

    @Override
    public void close() {
        socket_.close();
    }

    /* package */ InetSocketAddress getIkeAddress() {
        return ikeAddress_;
    }

    /* package */ InetSocketAddress getNatTraversalAddress() {
        return natTraversalAddress_;
    }

    /* package */ ChildSa getChild() {
        return child_;
    }

    /* package */ void setChild(
            final ChildSa child) {
        child_ = child;
    }

    /* package */ void send(
            final byte[] datagram,
            final InetSocketAddress to) throws IOException {
        socket_.send(new DatagramPacket(datagram, datagram.length, to));
    }

    /* package */ static TsPayload everything() {
        return new TsPayload(ImmutableList.of(TsPayload.TrafficSelector.ipv4(0, -1)));
    }

    /* package */ static Payload notify(
            final NotifyPayload notify) {
        return Payload.of(PayloadType.NOTIFY, notify.encode());
    }

    /* package */ static SaPayload ikeProposal(
            final IkeSuite suite) {
        return new SaPayload(ImmutableList.of(
                new Proposal(1, SaPayload.PROTOCOL_IKE, new byte[0], suite.transforms())));
    }

    /* package */ static SaPayload espProposal(
            final ChildSuite suite,
            final int pfsGroup,
            final int spi) {
        final ChildSuite offered = new ChildSuite(suite.encryption(), suite.keyBits(), suite.integrity(), pfsGroup);
        return new SaPayload(ImmutableList.of(new Proposal(1, SaPayload.PROTOCOL_ESP, Ints.toByteArray(spi),
                offered.transforms())));
    }

    private byte[] receive() throws IOException {
        final byte[] buffer = new byte[65_535];
        final DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
        try {
            socket_.receive(packet);
        } catch (final SocketTimeoutException e) {
            throw new IOException("Timed out waiting for the server", e);
        }

        return Arrays.copyOf(buffer, packet.getLength());
    }

}
