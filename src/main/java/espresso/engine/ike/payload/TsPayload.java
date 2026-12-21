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

package espresso.engine.ike.payload;

import com.google.common.collect.ImmutableList;
import com.google.common.collect.Lists;
import espresso.engine.ike.IkeParseException;

import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.util.List;

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * The Traffic Selector payloads, TSi and TSr (RFC 7296 3.13).
 *
 * <p>{@code selectors}: the traffic selectors.
 */
public record TsPayload(
        List<TrafficSelector> selectors) {

    public static final int TS_IPV4_ADDR_RANGE = 7;
    public static final int TS_IPV6_ADDR_RANGE = 8;

    private static final int FIXED_LENGTH = 4;
    private static final int SELECTOR_HEADER_LENGTH = 8;
    private static final int IPV4_LENGTH = 4;
    private static final int IPV6_LENGTH = 16;
    private static final int MAX_PORT = 0xFFFF;

    public TsPayload {
        checkNotNull(selectors, "Selectors cannot be null.");
    }

    /**
     * One traffic selector: an address range, an IP protocol (0 for any) and a port range.
     *
     * <p>{@code tsType}: {@link #TS_IPV4_ADDR_RANGE} or {@link #TS_IPV6_ADDR_RANGE}.
     * {@code ipProtocol}: the IP protocol, or 0 for any. {@code startPort}: the first port.
     * {@code endPort}: the last port. {@code startAddress}: the first address. {@code endAddress}:
     * the last address.
     */
    public record TrafficSelector(
            int tsType,
            int ipProtocol,
            int startPort,
            int endPort,
            byte[] startAddress,
            byte[] endAddress) {

        public TrafficSelector {
            checkNotNull(startAddress, "Start address cannot be null.");
            checkNotNull(endAddress, "End address cannot be null.");
        }

        /**
         * An IPv4 selector covering the addresses {@code start..end} (inclusive), any protocol
         * and port.
         */
        public static TrafficSelector ipv4(
                final int start,
                final int end) {
            return new TrafficSelector(TS_IPV4_ADDR_RANGE, 0, 0, MAX_PORT, toBytes(start), toBytes(end));
        }

        public boolean isIpv4() {
            return tsType == TS_IPV4_ADDR_RANGE;
        }

        public int startIpv4() {
            return ByteBuffer.wrap(startAddress).getInt();
        }

        public int endIpv4() {
            return ByteBuffer.wrap(endAddress).getInt();
        }

        /**
         * Whether this IPv4 selector's address range covers {@code address}.
         */
        public boolean containsIpv4(
                final int address) {
            return isIpv4()
                    && Integer.compareUnsigned(startIpv4(), address) <= 0
                    && Integer.compareUnsigned(address, endIpv4()) <= 0;
        }

        private static byte[] toBytes(
                final int address) {
            return ByteBuffer.allocate(IPV4_LENGTH).putInt(address).array();
        }

    }

    public static TsPayload parse(
            final byte[] body) {
        // Shorter, position() below threw IllegalArgumentException, which escaped as a bug.
        if (body.length < FIXED_LENGTH) {
            throw new IkeParseException("TS payload of " + body.length + " bytes");
        }

        try {
            final ByteBuffer buffer = ByteBuffer.wrap(body);
            final int count = Byte.toUnsignedInt(buffer.get());
            buffer.position(FIXED_LENGTH);
            final List<TrafficSelector> selectors = Lists.newArrayListWithCapacity(count);
            for (int i = 0; i < count; i++) {
                final int start = buffer.position();
                final int type = Byte.toUnsignedInt(buffer.get());
                final int protocol = Byte.toUnsignedInt(buffer.get());
                final int length = Short.toUnsignedInt(buffer.getShort());
                final int startPort = Short.toUnsignedInt(buffer.getShort());
                final int endPort = Short.toUnsignedInt(buffer.getShort());
                final int addressLength = (length - SELECTOR_HEADER_LENGTH) / 2;
                if (length < SELECTOR_HEADER_LENGTH || (length - SELECTOR_HEADER_LENGTH) % 2 != 0
                        || start + length > body.length) {
                    throw new IkeParseException("Invalid traffic selector length " + length);
                }

                // An address range of the wrong size is malformed, not merely unusual: later code
                // reads IPv4 selectors as 4 byte addresses (cf. Libreswan CVE-2023-23009).
                if ((type == TS_IPV4_ADDR_RANGE && addressLength != IPV4_LENGTH)
                        || (type == TS_IPV6_ADDR_RANGE && addressLength != IPV6_LENGTH)) {
                    throw new IkeParseException("Traffic selector type " + type + " with " + addressLength
                            + " byte addresses");
                }

                final byte[] startAddress = new byte[addressLength];
                final byte[] endAddress = new byte[addressLength];
                buffer.get(startAddress);
                buffer.get(endAddress);
                selectors.add(new TrafficSelector(type, protocol, startPort, endPort, startAddress, endAddress));
            }

            if (buffer.hasRemaining()) {
                throw new IkeParseException("Trailing bytes after traffic selectors");
            }

            return new TsPayload(ImmutableList.copyOf(selectors));
        } catch (final BufferUnderflowException e) {
            throw new IkeParseException("Truncated TS payload");
        }
    }

    public byte[] encode() {
        int length = FIXED_LENGTH;
        for (final TrafficSelector selector : selectors) {
            length += SELECTOR_HEADER_LENGTH + selector.startAddress().length + selector.endAddress().length;
        }

        final ByteBuffer out = ByteBuffer.allocate(length);
        out.put((byte) selectors.size());
        out.put(new byte[FIXED_LENGTH - 1]);
        for (final TrafficSelector selector : selectors) {
            out.put((byte) selector.tsType());
            out.put((byte) selector.ipProtocol());
            out.putShort((short) (SELECTOR_HEADER_LENGTH + selector.startAddress().length
                    + selector.endAddress().length));
            out.putShort((short) selector.startPort());
            out.putShort((short) selector.endPort());
            out.put(selector.startAddress());
            out.put(selector.endAddress());
        }

        return out.array();
    }

}
