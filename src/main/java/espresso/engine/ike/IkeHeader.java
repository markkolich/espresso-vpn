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

package espresso.engine.ike;

import java.nio.ByteBuffer;
import java.util.Optional;

/**
 * The fixed 28 byte header at the start of every IKEv2 message (RFC 7296 section 3.1).
 *
 * <pre>
 *  0                   1                   2                   3
 *  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |                       IKE SA Initiator's SPI                  |
 * |                                                               |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |                       IKE SA Responder's SPI                  |
 * |                                                               |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |  Next Payload | MjVer | MnVer | Exchange Type |     Flags     |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |                          Message ID                           |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |                            Length                             |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * </pre>
 *
 * <p>The message ID and length are unsigned 32-bit values on the wire, held here as longs.
 *
 * <p>{@code initiatorSpi}: the IKE SA initiator's SPI; never zero. {@code responderSpi}: the IKE SA
 * responder's SPI; zero in the first IKE_SA_INIT request. {@code nextPayload}: the type of the
 * first payload after the header; zero for none. {@code majorVersion}: 2 for IKEv2.
 * {@code minorVersion}: 0 for IKEv2. {@code exchangeType}: the exchange type, see
 * {@link ExchangeType}. {@code flags}: the {@link #FLAG_INITIATOR}, {@link #FLAG_VERSION} and
 * {@link #FLAG_RESPONSE} bits. {@code messageId}: the message ID, which orders requests and matches
 * responses to them. {@code length}: the length of the whole message, header included, in bytes.
 */
public record IkeHeader(
        long initiatorSpi,
        long responderSpi,
        int nextPayload,
        int majorVersion,
        int minorVersion,
        int exchangeType,
        int flags,
        long messageId,
        long length) {

    public static final int LENGTH = 28;

    public static final int IKE_MAJOR_VERSION = 2;

    /**
     * Set by the original initiator of the IKE SA, in requests and responses alike.
     */
    public static final int FLAG_INITIATOR = 0x08;

    /**
     * Set when the sender could speak a higher major version than the one in the header.
     */
    public static final int FLAG_VERSION = 0x10;

    /**
     * Set when the message is a response to a request with the same message ID.
     */
    public static final int FLAG_RESPONSE = 0x20;

    private static final int NIBBLE_MASK = 0x0F;
    private static final int NIBBLE_SHIFT = 4;

    /**
     * Reads a header from the buffer's current position, advancing it past the header.
     *
     * <p>The buffer must hold exactly one IKE message from its position to its limit, as a UDP
     * datagram does once any non-ESP marker is skipped, so the header's length field has to
     * match the bytes remaining. The version is not checked here: RFC 7296 requires a reply
     * with INVALID_MAJOR_VERSION to a request with a higher major version, so that decision
     * belongs to the caller.
     *
     * <p>{@code buffer}: the datagram, positioned at the start of the IKE message. Returns the
     * parsed header.
     *
     * @throws IkeParseException if the buffer is too short or the length field does not match
     */
    public static IkeHeader parse(
            final ByteBuffer buffer) {
        final int remaining = buffer.remaining();
        if (remaining < LENGTH) {
            throw new IkeParseException("IKE message too short for a header: " + remaining + " bytes");
        }

        final long initiatorSpi = buffer.getLong();
        final long responderSpi = buffer.getLong();
        final int nextPayload = Byte.toUnsignedInt(buffer.get());
        final int version = Byte.toUnsignedInt(buffer.get());
        final int exchangeType = Byte.toUnsignedInt(buffer.get());
        final int flags = Byte.toUnsignedInt(buffer.get());
        final long messageId = Integer.toUnsignedLong(buffer.getInt());
        final long length = Integer.toUnsignedLong(buffer.getInt());

        if (length != remaining) {
            throw new IkeParseException("IKE header length " + length + " does not match the "
                    + remaining + " bytes received");
        }

        return new IkeHeader(initiatorSpi, responderSpi, nextPayload,
                version >>> NIBBLE_SHIFT, version & NIBBLE_MASK, exchangeType, flags, messageId, length);
    }

    /**
     * Writes this header at the buffer's current position, advancing it by {@link #LENGTH}.
     */
    public void writeTo(
            final ByteBuffer buffer) {
        buffer.putLong(initiatorSpi);
        buffer.putLong(responderSpi);
        buffer.put((byte) nextPayload);
        buffer.put((byte) ((majorVersion << NIBBLE_SHIFT) | (minorVersion & NIBBLE_MASK)));
        buffer.put((byte) exchangeType);
        buffer.put((byte) flags);
        buffer.putInt((int) messageId);
        buffer.putInt((int) length);
    }

    public Optional<ExchangeType> getExchangeType() {
        return ExchangeType.of(exchangeType);
    }

    public boolean isInitiator() {
        return (flags & FLAG_INITIATOR) != 0;
    }

    public boolean isResponse() {
        return (flags & FLAG_RESPONSE) != 0;
    }

}
