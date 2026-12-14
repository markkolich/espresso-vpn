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

package espresso.engine.net;

import javax.annotation.Nullable;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;

/**
 * IPv4 packet helpers (RFC 791): header parsing, packet building and the Internet checksum
 * (RFC 1071). Addresses are ints in network byte order.
 */
public final class Ipv4 {

    public static final int PROTOCOL_ICMP = 1;
    public static final int PROTOCOL_TCP = 6;
    public static final int PROTOCOL_UDP = 17;

    public static final int MIN_HEADER_LENGTH = 20;

    private static final int VERSION = 4;
    private static final int DEFAULT_TTL = 64;
    private static final int FLAG_DONT_FRAGMENT = 0x4000;
    private static final int FLAG_MORE_FRAGMENTS = 0x2000;
    private static final int FRAGMENT_OFFSET_MASK = 0x1FFF;
    private static final int OCTET_MASK = 0xFF;
    private static final int WORD_MASK = 0xFFFF;

    private Ipv4() {
    }

    /**
     * The fields of an IPv4 header that Espresso uses.
     *
     * <p>{@code headerLength}: the header length in bytes. {@code totalLength}: the total packet
     * length in bytes. {@code protocol}: the payload protocol. {@code source}: the source address.
     * {@code destination}: the destination address. {@code fragment}: true if this is any fragment
     * of a fragmented packet.
     */
    public record Header(
            int headerLength,
            int totalLength,
            int protocol,
            int source,
            int destination,
            boolean fragment) {

        public int payloadLength() {
            return totalLength - headerLength;
        }

    }

    /**
     * Parses and sanity checks an IPv4 header.
     *
     * <p>Returns the header, or null if the packet is not a well-formed IPv4 packet.
     */
    @Nullable
    public static Header parseHeader(
            final byte[] packet) {
        if (packet.length < MIN_HEADER_LENGTH) {
            return null;
        }

        final ByteBuffer buffer = ByteBuffer.wrap(packet);
        final int versionIhl = Byte.toUnsignedInt(buffer.get(0));
        final int headerLength = (versionIhl & 0x0F) * 4;
        final int totalLength = Short.toUnsignedInt(buffer.getShort(2));
        if (versionIhl >>> 4 != VERSION || headerLength < MIN_HEADER_LENGTH || totalLength < headerLength
                || totalLength > packet.length) {
            return null;
        }

        final int flagsOffset = Short.toUnsignedInt(buffer.getShort(6));
        final boolean fragment = (flagsOffset & FLAG_MORE_FRAGMENTS) != 0 || (flagsOffset & FRAGMENT_OFFSET_MASK) != 0;

        return new Header(headerLength, totalLength, Byte.toUnsignedInt(buffer.get(9)), buffer.getInt(12),
                buffer.getInt(16), fragment);
    }

    /**
     * The destination address of a packet, without parsing the rest of the header; 0 for a
     * packet too short to have one (which {@link #parseHeader} then refuses).
     */
    public static int destination(
            final byte[] packet) {
        return packet.length < MIN_HEADER_LENGTH ? 0 : ByteBuffer.wrap(packet).getInt(16);
    }

    /**
     * Builds an IPv4 packet around a transport payload whose checksum is already filled in.
     */
    public static byte[] build(
            final int protocol,
            final int source,
            final int destination,
            final int identification,
            final byte[] payload) {
        final byte[] packet = new byte[MIN_HEADER_LENGTH + payload.length];
        System.arraycopy(payload, 0, packet, MIN_HEADER_LENGTH, payload.length);
        writeHeader(packet, protocol, source, destination, identification);

        return packet;
    }

    /**
     * Writes a 20 byte IPv4 header, checksum included, at the start of {@code packet}, whose
     * length is the packet's total length.
     */
    public static void writeHeader(
            final byte[] packet,
            final int protocol,
            final int source,
            final int destination,
            final int identification) {
        final ByteBuffer out = ByteBuffer.wrap(packet, 0, MIN_HEADER_LENGTH);
        out.put((byte) ((VERSION << 4) | (MIN_HEADER_LENGTH / 4)));
        out.put((byte) 0);
        out.putShort((short) packet.length);
        out.putShort((short) identification);
        out.putShort((short) FLAG_DONT_FRAGMENT);
        out.put((byte) DEFAULT_TTL);
        out.put((byte) protocol);
        out.putShort((short) 0);
        out.putInt(source);
        out.putInt(destination);
        final int checksum = checksum(packet, 0, MIN_HEADER_LENGTH, 0);
        packet[10] = (byte) (checksum >>> 8);
        packet[11] = (byte) checksum;
    }

    /**
     * The one's complement checksum of {@code data[offset, offset + length)}, starting from the
     * partial sum {@code initial} (e.g. a pseudo-header sum), already complemented.
     */
    public static int checksum(
            final byte[] data,
            final int offset,
            final int length,
            final long initial) {
        long sum = initial;
        int index = offset;
        final int end = offset + length;
        while (index + 1 < end) {
            sum += ((data[index] & OCTET_MASK) << 8) | (data[index + 1] & OCTET_MASK);
            index += 2;
        }

        if (index < end) {
            sum += (data[index] & OCTET_MASK) << 8;
        }

        while ((sum >>> 16) != 0) {
            sum = (sum & WORD_MASK) + (sum >>> 16);
        }

        return (int) (~sum & WORD_MASK);
    }

    /**
     * The partial (uncomplemented) sum of the TCP/UDP pseudo-header.
     */
    public static long pseudoHeaderSum(
            final int source,
            final int destination,
            final int protocol,
            final int length) {
        return wordSum(source) + wordSum(destination) + protocol + length;
    }

    public static int parse(
            final String dotted) {
        final String[] octets = dotted.trim().split("\\.");
        if (octets.length != 4) {
            throw new IllegalArgumentException("Not an IPv4 address: " + dotted);
        }

        int address = 0;
        for (final String octet : octets) {
            final int value = Integer.parseInt(octet);
            if (value < 0 || value > OCTET_MASK) {
                throw new IllegalArgumentException("Not an IPv4 address: " + dotted);
            }

            address = (address << 8) | value;
        }

        return address;
    }

    public static String format(
            final int address) {
        return octet(address, 24) + "." + octet(address, 16) + "." + octet(address, 8) + "." + octet(address, 0);
    }

    public static byte[] toBytes(
            final int address) {
        return ByteBuffer.allocate(4).putInt(address).array();
    }

    public static InetAddress toInetAddress(
            final int address) {
        try {
            return InetAddress.getByAddress(toBytes(address));
        } catch (final UnknownHostException e) {
            throw new IllegalStateException("Four bytes is always a valid IPv4 address", e);
        }
    }

    /**
     * The address of an {@link Inet4Address}, or empty for IPv6.
     */
    public static java.util.OptionalInt fromInetAddress(
            final InetAddress address) {
        if (address instanceof Inet4Address) {
            return java.util.OptionalInt.of(ByteBuffer.wrap(address.getAddress()).getInt());
        }

        return java.util.OptionalInt.empty();
    }

    /**
     * The sum of an address's two 16-bit words, its share of a pseudo-header checksum.
     */
    private static int wordSum(
            final int address) {
        return ((address >>> 16) & WORD_MASK) + (address & WORD_MASK);
    }

    /**
     * The octet of an address that sits {@code shift} bits up.
     */
    private static int octet(
            final int address,
            final int shift) {
        return (address >>> shift) & OCTET_MASK;
    }

}
