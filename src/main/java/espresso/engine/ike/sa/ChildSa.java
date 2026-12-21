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

package espresso.engine.ike.sa;

import com.google.common.collect.ImmutableList;
import com.google.common.primitives.Longs;
import espresso.engine.crypto.Bytes;
import espresso.engine.crypto.CryptoException;
import espresso.engine.crypto.PacketCipher;
import espresso.engine.crypto.PrfAlgorithm;
import espresso.engine.ike.payload.TsPayload;
import espresso.engine.loop.Scheduler.Cancellable;

import javax.annotation.Nullable;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.List;

import static com.google.common.base.Preconditions.checkNotNull;
import static com.google.common.primitives.Bytes.concat;

/**
 * One ESP Child SA in tunnel mode, and the ESP packet format itself (RFC 4303).
 *
 * <pre>
 *   SPI (4) | Sequence Number (4) | IV | ciphertext of (inner IP packet | Padding | Pad Length | Next Header) | ICV
 * </pre>
 *
 * <p>For AES-GCM the IV is the 64-bit sequence counter, unique per key as GCM requires, and
 * the associated data is {@code SPI | Sequence Number} (RFC 4106).
 *
 * <p>Two threads may share an SA. {@link #seal} and {@link #open} (the sequence counter, the
 * replay window, the ciphers and the scratch buffer) run on one thread only: the event loop, or
 * the crypto thread the SA is pinned to ({@code espresso.network.threads}). Everything else
 * (ownership, retirement) is the event loop's. The traffic counters are written by the former and
 * read by the latter.
 */
public final class ChildSa {

    public static final int HEADER_LENGTH = 8;

    private static final int NEXT_HEADER_IPV4 = 4;
    private static final int NEXT_HEADER_NONE = 59;
    private static final int TRAILER_LENGTH = 2;
    private static final long MAX_SEQUENCE = 0xFFFFFFFFL;

    /**
     * Enough for a full-size packet on a 1500 byte path; grown if a bigger one comes along.
     */
    private static final int SCRATCH_LENGTH = 2048;

    private final int inboundSpi_;
    private final int outboundSpi_;
    private final ChildSuite suite_;
    private final PacketCipher inbound_;
    private final PacketCipher outbound_;
    private final TsPayload tsi_;
    private final TsPayload tsr_;
    // TSr's IPv4 ranges, unpacked so the per-packet destination check allocates nothing.
    private final int[] destinationStarts_;
    private final int[] destinationEnds_;
    private final boolean anyDestination_;
    private final ReplayWindow replay_;
    private final long createdAt_;

    private IkeSa owner_;
    private long outboundSequence_;
    private byte[] scratch_;
    private boolean retired_;
    // Removes this SA a while after a rekey retired it; cancelled if its IKE SA goes first.
    private Cancellable lingerTimer_;

    // Written only by the thread that seals and opens this SA's packets; volatile so the status
    // API, on the event loop, reads whole values (a long is not atomic on a 32-bit JVM).
    private volatile long packetsIn_;
    private volatile long bytesIn_;
    private volatile long packetsOut_;
    private volatile long bytesOut_;

    /**
     * What {@link #open} found inside an authentic packet.
     */
    public enum Content {
        IPV4,
        DUMMY,
        UNSUPPORTED
    }

    /**
     * An authentic, decrypted ESP packet.
     *
     * <p>{@code content}: what it carries. {@code packet}: the inner packet, for
     * {@link Content#IPV4}. {@code newest}: whether its sequence number is the highest yet, so its
     * source address is where the client is now; a late packet may come from where it used to be.
     */
    public record Opened(
            Content content,
            @Nullable byte[] packet,
            boolean newest) {

        public Opened {
            checkNotNull(content, "Content cannot be null.");
        }

    }

    public ChildSa(
            final IkeSa owner,
            final int inboundSpi,
            final int outboundSpi,
            final ChildSuite suite,
            final PacketCipher inbound,
            final PacketCipher outbound,
            final TsPayload tsi,
            final TsPayload tsr,
            final long createdAt) {
        replay_ = new ReplayWindow();
        scratch_ = new byte[SCRATCH_LENGTH];

        owner_ = owner;
        inboundSpi_ = inboundSpi;
        outboundSpi_ = outboundSpi;
        suite_ = suite;
        inbound_ = inbound;
        outbound_ = outbound;
        tsi_ = tsi;
        tsr_ = tsr;
        createdAt_ = createdAt;
        final List<TsPayload.TrafficSelector> ipv4 = tsr.selectors().stream()
                .filter(TsPayload.TrafficSelector::isIpv4)
                .collect(ImmutableList.toImmutableList());
        destinationStarts_ = ipv4.stream().mapToInt(TsPayload.TrafficSelector::startIpv4).toArray();
        destinationEnds_ = ipv4.stream().mapToInt(TsPayload.TrafficSelector::endIpv4).toArray();
        anyDestination_ = ipv4.stream().anyMatch(ts -> ts.startIpv4() == 0 && ts.endIpv4() == -1);
    }

    /**
     * Whether TSr covers {@code destination}: packets from the client to anywhere else are not
     * this SA's to carry (RFC 4301 5.2), which is what makes a split tunnel one.
     */
    public boolean allowsDestination(
            final int destination) {
        if (anyDestination_) {
            return true;
        }

        for (int i = 0; i < destinationStarts_.length; i++) {
            if (Integer.compareUnsigned(destinationStarts_[i], destination) <= 0
                    && Integer.compareUnsigned(destination, destinationEnds_[i]) <= 0) {
                return true;
            }
        }

        return false;
    }

    /**
     * Derives a Child SA's two ciphers (RFC 7296 2.17):
     * {@code KEYMAT = prf+(SK_d, [g^ir (new) |] Ni | Nr)}, initiator-to-responder keys first.
     *
     * <p>Returns {@code [inbound, outbound]} from the responder's point of view.
     */
    public static PacketCipher[] deriveCiphers(
            final PrfAlgorithm prf,
            final byte[] skD,
            final ChildSuite suite,
            final byte[] sharedSecret,
            final byte[] nonceI,
            final byte[] nonceR) {
        final byte[] seed = sharedSecret != null
                ? concat(sharedSecret, nonceI, nonceR)
                : concat(nonceI, nonceR);
        final int encrLength = suite.encryptionKeyMaterialLength();
        final int integLength = suite.integrity().getKeyLength();
        final byte[] keymat = prf.plus(skD, seed, 2 * (encrLength + integLength));

        int offset = 0;
        final byte[] i2rEncr = Bytes.slice(keymat, offset, encrLength);
        offset += encrLength;
        final byte[] i2rInteg = Bytes.slice(keymat, offset, integLength);
        offset += integLength;
        final byte[] r2iEncr = Bytes.slice(keymat, offset, encrLength);

        offset += encrLength;
        final byte[] r2iInteg = Bytes.slice(keymat, offset, integLength);

        return new PacketCipher[] {
            PacketCipher.create(suite.encryption(), suite.keyBits(), i2rEncr, suite.integrity(), i2rInteg),
            PacketCipher.create(suite.encryption(), suite.keyBits(), r2iEncr, suite.integrity(), r2iInteg),
        };
    }

    /**
     * Encrypts an inner IPv4 packet into an ESP packet, or returns null once the 32-bit
     * sequence space is exhausted (the client rekeys long before).
     *
     * <p>The hot path: one allocation per packet (the packet itself). The plaintext is assembled
     * in a reused buffer and encrypted straight into the output, after the header it authenticates.
     */
    @Nullable
    public byte[] seal(
            final byte[] ipPacket) {
        if (outboundSequence_ >= MAX_SEQUENCE) {
            return null;
        }

        final long sequence = ++outboundSequence_;

        final int alignment = outbound_.getAlignment();
        final int padLength = (alignment - ((ipPacket.length + TRAILER_LENGTH) % alignment)) % alignment;
        final int plaintextLength = ipPacket.length + padLength + TRAILER_LENGTH;
        final byte[] plaintext = scratch(plaintextLength);
        System.arraycopy(ipPacket, 0, plaintext, 0, ipPacket.length);
        for (int i = 0; i < padLength; i++) {
            // RFC 4303 2.4: the default padding is 1, 2, 3, ...
            plaintext[ipPacket.length + i] = (byte) (i + 1);
        }

        plaintext[plaintextLength - 2] = (byte) padLength;
        plaintext[plaintextLength - 1] = (byte) NEXT_HEADER_IPV4;

        final byte[] packet = new byte[HEADER_LENGTH + outbound_.getOverhead() + plaintextLength];
        ByteBuffer.wrap(packet).putInt(outboundSpi_).putInt((int) sequence);
        final byte[] iv = outbound_.getEncryption().isAead()
                ? Longs.toByteArray(sequence)
                : Bytes.random(outbound_.getIvLength());
        outbound_.sealInto(packet, HEADER_LENGTH, iv, plaintext, 0, plaintextLength, packet, HEADER_LENGTH);

        packetsOut_++;
        bytesOut_ += ipPacket.length;

        return packet;
    }

    /**
     * Authenticates and decrypts an ESP packet addressed to this SA's inbound SPI.
     *
     * <p>Returns the decrypted content, or null if the sequence number is a replay or too old.
     *
     * @throws CryptoException if the packet fails authentication or is malformed
     */
    @Nullable
    public Opened open(
            final byte[] packet,
            final int length) {
        if (length < HEADER_LENGTH + inbound_.getOverhead()) {
            throw new CryptoException("ESP packet too short: " + length);
        }

        final long sequence = Integer.toUnsignedLong(ByteBuffer.wrap(packet, 4, 4).getInt());
        if (!replay_.check(sequence)) {
            return null;
        }

        final byte[] plaintext = scratch(length);
        final int plaintextLength = inbound_.openInto(packet, 0, HEADER_LENGTH, packet, HEADER_LENGTH,
                length - HEADER_LENGTH, plaintext, 0);
        final boolean newest = replay_.isNewest(sequence);
        replay_.accept(sequence);

        if (plaintextLength < TRAILER_LENGTH) {
            throw new CryptoException("ESP plaintext has no trailer");
        }

        final int nextHeader = Byte.toUnsignedInt(plaintext[plaintextLength - 1]);
        final int padLength = Byte.toUnsignedInt(plaintext[plaintextLength - 2]);
        final int innerLength = plaintextLength - TRAILER_LENGTH - padLength;
        if (innerLength < 0) {
            throw new CryptoException("ESP pad length exceeds the plaintext");
        }

        packetsIn_++;
        bytesIn_ += innerLength;
        if (nextHeader == NEXT_HEADER_NONE) {
            return new Opened(Content.DUMMY, null, newest);
        }

        if (nextHeader != NEXT_HEADER_IPV4) {
            return new Opened(Content.UNSUPPORTED, null, newest);
        }

        return new Opened(Content.IPV4, Arrays.copyOf(plaintext, innerLength), newest);
    }

    public int getInboundSpi() {
        return inboundSpi_;
    }

    public int getOutboundSpi() {
        return outboundSpi_;
    }

    public ChildSuite getSuite() {
        return suite_;
    }

    public TsPayload getTsi() {
        return tsi_;
    }

    public TsPayload getTsr() {
        return tsr_;
    }

    public long getCreatedAt() {
        return createdAt_;
    }

    public IkeSa getOwner() {
        return owner_;
    }

    public void setOwner(
            final IkeSa owner) {
        owner_ = owner;
    }

    /**
     * A retired SA has been replaced by a rekey: it still decrypts until the client deletes
     * it, but is no longer used to send.
     */
    public boolean isRetired() {
        return retired_;
    }

    /**
     * The timer that removes this SA once a rekey has retired it (event loop only).
     */
    public void setLingerTimer(
            final Cancellable lingerTimer) {
        lingerTimer_ = lingerTimer;
    }

    public void cancelLingerTimer() {
        if (lingerTimer_ != null) {
            lingerTimer_.cancel();
            lingerTimer_ = null;
        }
    }

    public void retire() {
        retired_ = true;
    }

    public long getPacketsIn() {
        return packetsIn_;
    }

    public long getBytesIn() {
        return bytesIn_;
    }

    public long getPacketsOut() {
        return packetsOut_;
    }

    public long getBytesOut() {
        return bytesOut_;
    }

    /**
     * A reused buffer of at least {@code length} bytes, for plaintext on its way in or out.
     */
    private byte[] scratch(
            final int length) {
        if (scratch_.length < length) {
            scratch_ = new byte[Math.max(length, scratch_.length * 2)];
        }

        return scratch_;
    }

}
