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

package espresso.engine.net;

import javax.annotation.Nullable;
import java.nio.ByteBuffer;

import static com.google.common.base.Preconditions.checkNotNull;
import static espresso.engine.crypto.Bytes.u16;

/**
 * A TCP segment (RFC 9293) inside an IPv4 packet: parsing what clients send, and building what
 * Espresso sends back. The MSS and Window Scale (RFC 7323) options are understood; Espresso never
 * offers SACK or timestamps, so neither is in use on any flow.
 *
 * <p>{@code sequence}: the sequence number. {@code acknowledgment}: the acknowledgment number.
 * {@code flags}: the control bits. {@code window}: the (unscaled) receive window. {@code mss}: the
 * MSS option, or -1 if absent. {@code windowScale}: the Window Scale option's shift count, or -1 if
 * absent. {@code payload}: the segment data.
 */
public record TcpSegment(
        int sourcePort,
        int destinationPort,
        int sequence,
        int acknowledgment,
        int flags,
        int window,
        int mss,
        int windowScale,
        byte[] payload) {

    public static final int FIN = 0x01;
    public static final int SYN = 0x02;
    public static final int RST = 0x04;
    public static final int PSH = 0x08;
    public static final int ACK = 0x10;

    private static final int HEADER_LENGTH = 20;
    private static final int OPTION_END = 0;
    private static final int OPTION_NOP = 1;
    private static final int OPTION_MSS = 2;
    private static final int MSS_OPTION_LENGTH = 4;
    private static final int OPTION_WINDOW_SCALE = 3;
    private static final int WINDOW_SCALE_OPTION_LENGTH = 3;

    private static final int FLAGS_MASK = 0x3F;

    /**
     * Writes a segment's payload into the packet being built, at {@code offset}.
     */
    public TcpSegment {
        checkNotNull(payload, "Payload cannot be null.");
    }

    @FunctionalInterface
    public interface PayloadWriter {

        void write(
                final byte[] packet,
                final int offset);

    }

    /**
     * What the segments sent one way on a connection share: where they come from and go to, and
     * the options they carry.
     *
     * <p>{@code source} and {@code sourcePort}: the sender's address and port. {@code destination}
     * and {@code destinationPort}: the receiver's. {@code mss}: the MSS option to include (on
     * SYN-ACK), or -1 for none. {@code windowScale}: the Window Scale shift to offer (on SYN-ACK),
     * or -1 for none.
     */
    public record Template(
            int source,
            int sourcePort,
            int destination,
            int destinationPort,
            int mss,
            int windowScale) {

    }

    public boolean has(
            final int flag) {
        return (flags & flag) != 0;
    }

    /**
     * Whether it carries neither data nor a FIN: a bare ACK, or a window update.
     */
    /* package */ boolean isBare() {
        return payload.length == 0 && !has(FIN);
    }

    /**
     * Whether sequence number {@code a} comes after {@code b}, modulo 2^32 (RFC 9293 3.4).
     */
    /* package */ static boolean seqGt(
            final int a,
            final int b) {
        return a - b > 0;
    }

    /**
     * Parses the TCP segment in an IPv4 packet.
     *
     * <p>Returns the segment, or null if it is malformed.
     */
    @Nullable
    public static TcpSegment parse(
            final byte[] packet,
            final Ipv4.Header ip) {
        final int offset = ip.headerLength();
        final int length = ip.payloadLength();
        if (length < HEADER_LENGTH) {
            return null;
        }

        final ByteBuffer buffer = ByteBuffer.wrap(packet, offset, length);
        final int sourcePort = Short.toUnsignedInt(buffer.getShort());
        final int destinationPort = Short.toUnsignedInt(buffer.getShort());
        final int sequence = buffer.getInt();
        final int acknowledgment = buffer.getInt();
        final int dataOffset = (Byte.toUnsignedInt(buffer.get()) >>> 4) * 4;
        final int flags = Byte.toUnsignedInt(buffer.get()) & FLAGS_MASK;
        final int window = Short.toUnsignedInt(buffer.getShort());
        if (dataOffset < HEADER_LENGTH || dataOffset > length) {
            return null;
        }

        int mss = -1;
        int windowScale = -1;
        int position = offset + HEADER_LENGTH;
        final int optionsEnd = offset + dataOffset;
        while (position < optionsEnd) {
            final int kind = Byte.toUnsignedInt(packet[position]);
            if (kind == OPTION_END) {
                break;
            }

            if (kind == OPTION_NOP) {
                position++;
                continue;
            }

            if (position + 1 >= optionsEnd) {
                break;
            }

            final int optionLength = Byte.toUnsignedInt(packet[position + 1]);
            if (optionLength < 2 || position + optionLength > optionsEnd) {
                break;
            }

            if (kind == OPTION_MSS && optionLength == MSS_OPTION_LENGTH) {
                mss = u16(packet, position + 2);
            } else if (kind == OPTION_WINDOW_SCALE && optionLength == WINDOW_SCALE_OPTION_LENGTH) {
                windowScale = packet[position + 2] & 0xFF;
            }

            position += optionLength;
        }

        final byte[] payload = new byte[length - dataOffset];
        System.arraycopy(packet, offset + dataOffset, payload, 0, payload.length);

        return new TcpSegment(sourcePort, destinationPort, sequence, acknowledgment, flags, window, mss, windowScale,
                payload);
    }

    /**
     * Builds a whole IPv4 packet carrying a TCP segment, checksums included, with the addresses,
     * ports and options of {@code template}.
     */
    public static byte[] build(
            final Template template,
            final int sequence,
            final int acknowledgment,
            final int flags,
            final int window,
            final byte[] payload,
            final int identification) {
        return build(template, sequence, acknowledgment, flags, window, payload.length,
                (packet, offset) -> System.arraycopy(payload, 0, packet, offset, payload.length), identification);
    }

    /**
     * Builds a whole IPv4 packet carrying a TCP segment, checksums included, with the addresses,
     * ports and options of {@code template}, in one array: the payload is written straight into it
     * by {@code payload}, with no intermediate copies.
     */
    public static byte[] build(
            final Template template,
            final int sequence,
            final int acknowledgment,
            final int flags,
            final int window,
            final int payloadLength,
            final PayloadWriter payload,
            final int identification) {
        final int source = template.source();
        final int destination = template.destination();
        final int mss = template.mss();
        final int windowScale = template.windowScale();
        // Window Scale is 3 bytes, preceded by a NOP to keep the header 4 byte aligned.
        final int optionsLength = (mss >= 0 ? MSS_OPTION_LENGTH : 0) + (windowScale >= 0 ? 4 : 0);
        final int headerLength = HEADER_LENGTH + optionsLength;
        final int tcpOffset = Ipv4.MIN_HEADER_LENGTH;
        final byte[] packet = new byte[tcpOffset + headerLength + payloadLength];
        final ByteBuffer segment = ByteBuffer.wrap(packet, tcpOffset, headerLength);
        segment.putShort((short) template.sourcePort());
        segment.putShort((short) template.destinationPort());
        segment.putInt(sequence);
        segment.putInt(acknowledgment);
        segment.put((byte) ((headerLength / 4) << 4));
        segment.put((byte) flags);
        segment.putShort((short) window);
        segment.putShort((short) 0);
        segment.putShort((short) 0);
        if (mss >= 0) {
            segment.put((byte) OPTION_MSS);
            segment.put((byte) MSS_OPTION_LENGTH);
            segment.putShort((short) mss);
        }

        if (windowScale >= 0) {
            segment.put((byte) OPTION_NOP);
            segment.put((byte) OPTION_WINDOW_SCALE);
            segment.put((byte) WINDOW_SCALE_OPTION_LENGTH);
            segment.put((byte) windowScale);
        }

        if (payloadLength > 0) {
            payload.write(packet, tcpOffset + headerLength);
        }

        final int tcpLength = headerLength + payloadLength;
        final int checksum = Ipv4.checksum(packet, tcpOffset, tcpLength,
                Ipv4.pseudoHeaderSum(source, destination, Ipv4.PROTOCOL_TCP, tcpLength));
        packet[tcpOffset + 16] = (byte) (checksum >>> 8);
        packet[tcpOffset + 17] = (byte) checksum;
        Ipv4.writeHeader(packet, Ipv4.PROTOCOL_TCP, source, destination, identification);

        return packet;
    }

}
