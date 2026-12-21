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
 * The Security Association payload (RFC 7296 3.3): proposals, each a set of transforms.
 *
 * <p>{@code proposals}: the proposals, in the sender's order of preference.
 */
public record SaPayload(
        List<Proposal> proposals) {

    public static final int PROTOCOL_IKE = 1;
    public static final int PROTOCOL_ESP = 3;

    public static final int TRANSFORM_ENCR = 1;
    public static final int TRANSFORM_PRF = 2;
    public static final int TRANSFORM_INTEG = 3;
    public static final int TRANSFORM_DH = 4;
    public static final int TRANSFORM_ESN = 5;

    private static final int LAST = 0;
    private static final int MORE_PROPOSALS = 2;
    private static final int MORE_TRANSFORMS = 3;

    private static final int PROPOSAL_HEADER_LENGTH = 8;
    private static final int TRANSFORM_HEADER_LENGTH = 8;

    private static final int ATTRIBUTE_FORMAT_TV = 0x8000;
    private static final int ATTRIBUTE_KEY_LENGTH = 14;

    public SaPayload {
        checkNotNull(proposals, "Proposals cannot be null.");
    }

    /**
     * One transform. Only the Key Length attribute is understood; a transform carrying any
     * other attribute is marked so that it is never selected (RFC 7296 3.3.6).
     *
     * <p>{@code type}: the transform type, e.g. {@link #TRANSFORM_ENCR}. {@code id}: the transform
     * ID. {@code keyLength}: the Key Length attribute in bits, or -1 if absent.
     * {@code unknownAttributes}: true if the transform carries attributes we do not understand.
     */
    public record Transform(
            int type,
            int id,
            int keyLength,
            boolean unknownAttributes) {

        public static Transform of(
                final int type,
                final int id) {
            return new Transform(type, id, -1, false);
        }

        public static Transform withKeyLength(
                final int type,
                final int id,
                final int keyLength) {
            return new Transform(type, id, keyLength, false);
        }

        private int encodedLength() {
            return TRANSFORM_HEADER_LENGTH + (keyLength >= 0 ? 4 : 0);
        }

    }

    /**
     * One proposal.
     *
     * <p>{@code number}: the proposal number, echoed back in the response. {@code protocolId}:
     * {@link #PROTOCOL_IKE} or {@link #PROTOCOL_ESP}. {@code spi}: the SPI: empty in IKE_SA_INIT, 8
     * bytes for an IKE SA rekey, 4 for ESP.
     */
    public record Proposal(
            int number,
            int protocolId,
            byte[] spi,
            List<Transform> transforms) {

        public Proposal {
            checkNotNull(spi, "SPI cannot be null.");
            checkNotNull(transforms, "Transforms cannot be null.");
        }

        public List<Transform> ofType(
                final int type) {
            return transforms.stream()
                    .filter(t -> t.type() == type)
                    .collect(ImmutableList.toImmutableList());
        }

        private int encodedLength() {
            int length = PROPOSAL_HEADER_LENGTH + spi.length;
            for (final Transform transform : transforms) {
                length += transform.encodedLength();
            }

            return length;
        }

    }

    public static SaPayload parse(
            final byte[] body) {
        try {
            final ByteBuffer buffer = ByteBuffer.wrap(body);
            final List<Proposal> proposals = Lists.newArrayList();
            int last = MORE_PROPOSALS;
            while (last == MORE_PROPOSALS) {
                final int start = buffer.position();
                last = Byte.toUnsignedInt(buffer.get());
                buffer.get();
                final int length = Short.toUnsignedInt(buffer.getShort());
                if ((last != LAST && last != MORE_PROPOSALS) || length < PROPOSAL_HEADER_LENGTH
                        || start + length > body.length) {
                    throw new IkeParseException("Invalid proposal substructure");
                }

                final int number = Byte.toUnsignedInt(buffer.get());
                final int protocolId = Byte.toUnsignedInt(buffer.get());
                final int spiSize = Byte.toUnsignedInt(buffer.get());
                final int transformCount = Byte.toUnsignedInt(buffer.get());
                final byte[] spi = new byte[spiSize];
                buffer.get(spi);
                final List<Transform> transforms = Lists.newArrayListWithCapacity(transformCount);
                for (int i = 0; i < transformCount; i++) {
                    transforms.add(parseTransform(buffer, start + length));
                }

                if (buffer.position() != start + length) {
                    throw new IkeParseException("Proposal length does not match its transforms");
                }

                proposals.add(new Proposal(number, protocolId, spi, ImmutableList.copyOf(transforms)));
            }

            if (buffer.hasRemaining()) {
                throw new IkeParseException("Trailing bytes after the last proposal");
            }

            return new SaPayload(ImmutableList.copyOf(proposals));
        } catch (final BufferUnderflowException e) {
            throw new IkeParseException("Truncated SA payload");
        }
    }

    public byte[] encode() {
        int length = 0;
        for (final Proposal proposal : proposals) {
            length += proposal.encodedLength();
        }

        final ByteBuffer out = ByteBuffer.allocate(length);
        for (int p = 0; p < proposals.size(); p++) {
            final Proposal proposal = proposals.get(p);
            out.put((byte) (p + 1 < proposals.size() ? MORE_PROPOSALS : LAST));
            out.put((byte) 0);
            out.putShort((short) proposal.encodedLength());
            out.put((byte) proposal.number());
            out.put((byte) proposal.protocolId());
            out.put((byte) proposal.spi().length);
            out.put((byte) proposal.transforms().size());
            out.put(proposal.spi());
            for (int t = 0; t < proposal.transforms().size(); t++) {
                final Transform transform = proposal.transforms().get(t);
                out.put((byte) (t + 1 < proposal.transforms().size() ? MORE_TRANSFORMS : LAST));
                out.put((byte) 0);
                out.putShort((short) transform.encodedLength());
                out.put((byte) transform.type());
                out.put((byte) 0);
                out.putShort((short) transform.id());
                if (transform.keyLength() >= 0) {
                    out.putShort((short) (ATTRIBUTE_FORMAT_TV | ATTRIBUTE_KEY_LENGTH));
                    out.putShort((short) transform.keyLength());
                }
            }
        }

        return out.array();
    }

    private static Transform parseTransform(
            final ByteBuffer buffer,
            final int proposalEnd) {
        final int start = buffer.position();
        final int last = Byte.toUnsignedInt(buffer.get());
        buffer.get();
        final int length = Short.toUnsignedInt(buffer.getShort());
        if ((last != LAST && last != MORE_TRANSFORMS) || length < TRANSFORM_HEADER_LENGTH
                || start + length > proposalEnd) {
            throw new IkeParseException("Invalid transform substructure");
        }

        final int type = Byte.toUnsignedInt(buffer.get());
        buffer.get();
        final int id = Short.toUnsignedInt(buffer.getShort());

        int keyLength = -1;
        boolean unknownAttributes = false;
        while (buffer.position() < start + length) {
            final int attributeType = Short.toUnsignedInt(buffer.getShort());
            final int value = Short.toUnsignedInt(buffer.getShort());
            if ((attributeType & ATTRIBUTE_FORMAT_TV) != 0) {
                if ((attributeType & ~ATTRIBUTE_FORMAT_TV) == ATTRIBUTE_KEY_LENGTH) {
                    keyLength = value;
                } else {
                    unknownAttributes = true;
                }
            } else {
                // TLV: value is the length of the attribute value that follows.
                if (buffer.position() + value > start + length) {
                    throw new IkeParseException("Transform attribute overruns its transform");
                }

                buffer.position(buffer.position() + value);
                unknownAttributes = true;
            }
        }

        if (buffer.position() != start + length) {
            throw new IkeParseException("Transform attributes overrun the transform");
        }

        return new Transform(type, id, keyLength, unknownAttributes);
    }

}
