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

package espresso.engine.ike;

import com.google.common.collect.ImmutableList;
import espresso.engine.crypto.Bytes;
import espresso.engine.crypto.PacketCipher;
import espresso.engine.ike.payload.NotifyPayload;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;

import static com.google.common.base.Preconditions.checkNotNull;
import static com.google.common.primitives.Bytes.concat;

/**
 * A whole IKEv2 message: the header and its payloads. For an encrypted message the payloads
 * are the ones inside the SK payload, after decryption.
 *
 * <p>{@code header}: the IKE header. {@code payloads}: the (decrypted) payloads, in order.
 */
public record IkeMessage(
        IkeHeader header,
        List<Payload> payloads) {

    private static final int SK_AAD_LENGTH = IkeHeader.LENGTH + Payload.HEADER_LENGTH;

    public IkeMessage {
        checkNotNull(header, "Header cannot be null.");
        checkNotNull(payloads, "Payloads cannot be null.");
    }

    public Optional<Payload> first(
            final int type) {
        return payloads.stream()
                .filter(p -> p.type() == type)
                .findFirst();
    }

    public List<Payload> all(
            final int type) {
        return payloads.stream()
                .filter(p -> p.type() == type)
                .collect(ImmutableList.toImmutableList());
    }

    public List<NotifyPayload> notifies() {
        return all(PayloadType.NOTIFY).stream()
                .map(p -> NotifyPayload.parse(p.body()))
                .collect(ImmutableList.toImmutableList());
    }

    public Optional<NotifyPayload> findNotify(
            final int notifyType) {
        return notifies().stream()
                .filter(n -> n.type() == notifyType)
                .findFirst();
    }

    /**
     * A received message before decryption.
     *
     * <p>{@code bytes}: the raw message, header included. {@code header}: the parsed header.
     * {@code chain}: the plain payloads and the SK payload, if any.
     */
    public record Received(
            byte[] bytes,
            IkeHeader header,
            Payload.Chain chain) {

        public Received {
            checkNotNull(bytes, "Bytes cannot be null.");
            checkNotNull(header, "Header cannot be null.");
            checkNotNull(chain, "Chain cannot be null.");
        }

        public boolean isEncrypted() {
            return chain.encrypted() != null;
        }

        public IkeMessage plain() {
            return new IkeMessage(header, chain.payloads());
        }

        /**
         * Verifies and decrypts the SK payload (RFC 7296 3.14).
         *
         * @throws CryptoException if authentication fails
         * @throws IkeParseException if the decrypted payloads are malformed
         */
        public IkeMessage decrypt(
                final PacketCipher cipher) {
            final Payload.Encrypted sk = chain.encrypted();
            if (sk == null) {
                throw new IkeParseException("Message has no SK payload");
            }

            final byte[] associatedData = Arrays.copyOfRange(bytes, 0, sk.headerOffset() + Payload.HEADER_LENGTH);
            final byte[] plaintext = cipher.open(associatedData, sk.body());
            if (plaintext.length == 0) {
                throw new IkeParseException("Empty SK plaintext");
            }

            final int padLength = Byte.toUnsignedInt(plaintext[plaintext.length - 1]);
            final int innerLength = plaintext.length - 1 - padLength;
            if (innerLength < 0) {
                throw new IkeParseException("SK pad length " + padLength + " exceeds the plaintext");
            }

            final Payload.Chain inner = Payload.parseChain(ByteBuffer.wrap(plaintext, 0, innerLength),
                    sk.firstInnerType());
            if (inner.encrypted() != null) {
                throw new IkeParseException("Nested SK payload");
            }

            return new IkeMessage(header, inner.payloads());
        }

    }

    /**
     * Parses a message's header and payload chain, without decrypting anything.
     */
    public static Received parse(
            final byte[] bytes) {
        final ByteBuffer buffer = ByteBuffer.wrap(bytes);
        final IkeHeader header = IkeHeader.parse(buffer);

        return new Received(bytes, header, Payload.parseChain(buffer, header.nextPayload()));
    }

    /**
     * Encodes an unencrypted message (IKE_SA_INIT). The header's next payload and length fields
     * are computed.
     */
    public static byte[] encode(
            final IkeHeader header,
            final List<Payload> payloads) {
        final int length = IkeHeader.LENGTH + Payload.encodedLength(payloads);
        final ByteBuffer out = ByteBuffer.allocate(length);
        withLayout(header, payloads.isEmpty() ? PayloadType.NONE : payloads.get(0).type(), length).writeTo(out);
        Payload.encodeChain(out, payloads, PayloadType.NONE);

        return out.array();
    }

    /**
     * Encodes a message whose payloads are all inside one SK payload. The header's next payload
     * and length fields are computed.
     */
    public static byte[] encodeEncrypted(
            final IkeHeader header,
            final List<Payload> payloads,
            final PacketCipher cipher) {
        final int innerLength = Payload.encodedLength(payloads);
        final int alignment = cipher.getAlignment();
        final int padLength = (alignment - ((innerLength + 1) % alignment)) % alignment;
        final ByteBuffer plaintext = ByteBuffer.allocate(innerLength + padLength + 1);
        Payload.encodeChain(plaintext, payloads, PayloadType.NONE);
        plaintext.position(plaintext.position() + padLength);
        plaintext.put((byte) padLength);

        final int skBodyLength = cipher.getIvLength() + plaintext.capacity() + cipher.getIcvLength();
        final int length = SK_AAD_LENGTH + skBodyLength;
        final ByteBuffer associatedData = ByteBuffer.allocate(SK_AAD_LENGTH);
        withLayout(header, PayloadType.SK, length).writeTo(associatedData);
        Payload.writeHeader(associatedData, payloads.isEmpty() ? PayloadType.NONE : payloads.get(0).type(), false,
                skBodyLength);

        final byte[] sealed = cipher.seal(associatedData.array(), Bytes.random(cipher.getIvLength()),
                plaintext.array());
        return concat(associatedData.array(), sealed);
    }

    private static IkeHeader withLayout(
            final IkeHeader header,
            final int nextPayload,
            final int length) {
        return new IkeHeader(header.initiatorSpi(), header.responderSpi(), nextPayload, header.majorVersion(),
                header.minorVersion(), header.exchangeType(), header.flags(), header.messageId(), length);
    }

}
