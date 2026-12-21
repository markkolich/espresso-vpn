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
import com.google.common.primitives.Ints;
import com.google.common.primitives.Longs;
import espresso.engine.crypto.Bytes;
import espresso.engine.ike.ExchangeType;
import espresso.engine.ike.IkeHeader;
import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.NotifyType;
import espresso.engine.ike.Payload;
import espresso.engine.ike.PayloadType;
import espresso.engine.ike.payload.NotifyPayload;
import espresso.engine.ike.payload.SaPayload;

import java.net.InetSocketAddress;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.List;
import java.util.OptionalInt;

/**
 * What the exchanges of an {@link IkeResponder} build their responses from: headers, Notify and
 * SA payloads, NAT detection, and the checks every request gets.
 */
final class ResponderUtils {

    /* package */ static final int NONCE_LENGTH = 32;

    private static final int MIN_NONCE_LENGTH = 16;
    private static final int MAX_NONCE_LENGTH = 256;
    private static final int NAT_DETECTION_HASH_LENGTH = 20;

    private ResponderUtils() {
    }

    /**
     * Whether a nonce's length is within RFC 7296 2.10's bounds (and ours).
     */
    /* package */ static boolean hasValidNonceLength(
            final byte[] nonce) {
        return nonce.length >= MIN_NONCE_LENGTH && nonce.length <= MAX_NONCE_LENGTH;
    }

    /* package */ static boolean hasNotify(
            final List<NotifyPayload> notifies,
            final int type) {
        return notifies.stream().anyMatch(n -> n.type() == type);
    }

    /**
     * NAT detection payloads (RFC 7296 2.23). The source hash is deliberately wrong, so the
     * client always believes the responder is behind a NAT and uses UDP encapsulation.
     */
    /* package */ static List<Payload> natDetection(
            final long spiI,
            final long spiR,
            final InetSocketAddress peer) {
        return ImmutableList.of(
                notifyPayload(NotifyPayload.of(NotifyType.NAT_DETECTION_SOURCE_IP,
                        Bytes.random(NAT_DETECTION_HASH_LENGTH))),
                notifyPayload(NotifyPayload.of(NotifyType.NAT_DETECTION_DESTINATION_IP,
                        natHash(spiI, spiR, peer))));
    }

    /* package */ static byte[] childSaPayload(
            final int proposalNumber,
            final ChildSa child) {
        final ChildSuite suite = child.getSuite();
        return new SaPayload(ImmutableList.of(new SaPayload.Proposal(proposalNumber, SaPayload.PROTOCOL_ESP,
                Ints.toByteArray(child.getInboundSpi()), suite.transforms()))).encode();
    }

    /* package */ static IkeHeader responseHeader(
            final long spiI,
            final long spiR,
            final ExchangeType exchange,
            final long messageId) {
        return new IkeHeader(spiI, spiR, 0, IkeHeader.IKE_MAJOR_VERSION, 0, exchange.getValue(),
                IkeHeader.FLAG_RESPONSE, messageId, 0L);
    }

    /* package */ static Payload notifyPayload(
            final NotifyPayload notify) {
        return Payload.of(PayloadType.NOTIFY, notify.encode());
    }

    /* package */ static byte[] groupBytes(
            final int group) {
        return new byte[] {(byte) (group >>> 8), (byte) group};
    }

    /**
     * The type of the first payload we do not understand that has its critical bit set.
     */
    /* package */ static OptionalInt unsupportedCritical(
            final IkeMessage message) {
        return message.payloads().stream()
                .filter(p -> p.critical() && !PayloadType.isKnown(p.type()))
                .mapToInt(Payload::type)
                .findFirst();
    }

    private static byte[] natHash(
            final long spiI,
            final long spiR,
            final InetSocketAddress address) {
        try {
            final MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            sha1.update(Longs.toByteArray(spiI));
            sha1.update(Longs.toByteArray(spiR));
            final byte[] ip = address.getAddress().getAddress();
            sha1.update(ip);
            sha1.update(new byte[] {(byte) (address.getPort() >>> 8), (byte) address.getPort()});
            return sha1.digest();
        } catch (final NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-1 is unavailable", e);
        }
    }

}
