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

package espresso.net;

import java.nio.ByteBuffer;

/**
 * A TCP segment (RFC 9293) inside an IPv4 packet: parsing what clients send, and building what
 * Espresso sends back. Only the MSS option is understood; Espresso never offers window scaling,
 * SACK or timestamps, so none are in use on any flow.
 *
 * @param sourcePort the source port
 * @param destinationPort the destination port
 * @param sequence the sequence number
 * @param acknowledgment the acknowledgment number
 * @param flags the control bits
 * @param window the (unscaled) receive window
 * @param mss the MSS option, or -1 if absent
 * @param payload the segment data
 */
public record TcpSegment(
        int sourcePort,
        int destinationPort,
        int sequence,
        int acknowledgment,
        int flags,
        int window,
        int mss,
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
    private static final int FLAGS_MASK = 0x3F;

    public boolean has(
            final int flag) {
        return (flags & flag) != 0;
    }

    /**
     * Parses the TCP segment in an IPv4 packet.
     *
     * @return the segment, or null if it is malformed
     */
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
                mss = ((packet[position + 2] & 0xFF) << 8) | (packet[position + 3] & 0xFF);
            }
            position += optionLength;
        }

        final byte[] payload = new byte[length - dataOffset];
        System.arraycopy(packet, offset + dataOffset, payload, 0, payload.length);
        return new TcpSegment(sourcePort, destinationPort, sequence, acknowledgment, flags, window, mss, payload);
    }

    /**
     * Builds a whole IPv4 packet carrying a TCP segment, checksums included.
     *
     * @param mss the MSS option to include (on SYN-ACK), or -1 for none
     */
    public static byte[] build(
            final int source,
            final int sourcePort,
            final int destination,
            final int destinationPort,
            final int sequence,
            final int acknowledgment,
            final int flags,
            final int window,
            final int mss,
            final byte[] payload,
            final int identification) {
        final int optionsLength = mss >= 0 ? MSS_OPTION_LENGTH : 0;
        final int headerLength = HEADER_LENGTH + optionsLength;
        final ByteBuffer segment = ByteBuffer.allocate(headerLength + payload.length);
        segment.putShort((short) sourcePort);
        segment.putShort((short) destinationPort);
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
        segment.put(payload);
        final byte[] bytes = segment.array();
        final int checksum = Ipv4.checksum(bytes, 0, bytes.length,
                Ipv4.pseudoHeaderSum(source, destination, Ipv4.PROTOCOL_TCP, bytes.length));
        bytes[16] = (byte) (checksum >>> 8);
        bytes[17] = (byte) checksum;
        return Ipv4.build(Ipv4.PROTOCOL_TCP, source, destination, identification, bytes);
    }

}
