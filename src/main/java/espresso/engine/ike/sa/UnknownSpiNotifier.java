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
import espresso.engine.crypto.Bytes;
import espresso.engine.ike.ExchangeType;
import espresso.engine.ike.IkeHeader;
import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.NotifyType;
import espresso.engine.ike.payload.NotifyPayload;
import espresso.engine.ike.payload.SaPayload;
import espresso.engine.ike.sa.IkeResponder.Stats;
import espresso.engine.ike.sa.IkeResponder.Transport;
import espresso.engine.loop.Scheduler;

import java.net.InetSocketAddress;

import static espresso.engine.ike.sa.ResponderUtils.notifyPayload;

/**
 * Unprotected hints to clients whose SAs an {@link IkeResponder} doesn't know, typically ones
 * from before a restart: INVALID_IKE_SPI for an encrypted request, INVALID_SPI for ESP. Anyone
 * can solicit one, so they are rate limited ({@link NotifyLimiter}). Confined to the event loop.
 */
final class UnknownSpiNotifier {

    /**
     * An unprotected INVALID_SPI hint, ESP's SPI included: header, Notify payload header, the
     * Notify's fixed fields and the 4 byte SPI, plus the non-ESP marker. Only an ESP packet at
     * least this long gets one, so a hint is never larger than what solicited it.
     */
    private static final int INVALID_SPI_HINT_LENGTH = IkeHeader.LENGTH + 4 + 4 + 4 + 4;

    private final SaRegistry registry_;
    private final Transport transport_;
    private final Scheduler scheduler_;
    private final Stats stats_;
    private final NotifyLimiter unknownSpiLimiter_;

    /* package */ UnknownSpiNotifier(
            final ExchangeContext context) {
        unknownSpiLimiter_ = new NotifyLimiter(1_000L, 20);

        registry_ = context.getRegistry();
        transport_ = context.getTransport();
        scheduler_ = context.getScheduler();
        stats_ = context.getStats();
    }

    /**
     * Answers an ESP packet for a Child SA Espresso doesn't know, from an address with no IKE SA
     * at all (a client connected from before a restart), with an unprotected INFORMATIONAL
     * carrying INVALID_SPI and that SPI (RFC 7296 1.5): a hint the client may use to connect
     * again. Not sent to an address that has an IKE SA, whose late packets for a Child SA just
     * rekeyed away are expected; nor for an ESP packet shorter than the hint itself.
     *
     * <p>{@code length}: the UDP payload's length.
     */
    /* package */ void onUnknownEsp(
            final int spi,
            final InetSocketAddress peer,
            final int length) {
        if (length < INVALID_SPI_HINT_LENGTH
                || registry_.all().stream().anyMatch(sa -> peer.equals(sa.getPeer()))
                || !unknownSpiLimiter_.tryAcquire(peer, scheduler_.now())) {
            return;
        }

        // No SPIs mean anything to the client here; RFC 7296 1.5 allows random ones.
        final IkeHeader header = new IkeHeader(Bytes.randomLong() | 1L, 0L, 0, IkeHeader.IKE_MAJOR_VERSION, 0,
                ExchangeType.INFORMATIONAL.getValue(), IkeHeader.FLAG_INITIATOR, 0L, 0L);
        final NotifyPayload invalidSpi = new NotifyPayload(SaPayload.PROTOCOL_ESP, Ints.toByteArray(spi),
                NotifyType.INVALID_SPI, new byte[0]);
        transport_.sendIke(IkeMessage.encode(header, ImmutableList.of(notifyPayload(invalidSpi))), peer, true);
        stats_.countUnknownSpiNotify();
    }

    /**
     * Answers an encrypted request on an IKE SA Espresso doesn't know, typically one from before
     * a restart: an unprotected response with the request's SPIs and message ID and an
     * INVALID_IKE_SPI notification (RFC 7296 2.21.4), so the client can tell the SA is gone and
     * connect again rather than wait for its liveness checks to time out. Unprotected, it is only
     * a hint that a client may ignore; rate limited, since anyone can solicit one.
     */
    /* package */ void notifyInvalidIkeSpi(
            final IkeHeader request,
            final InetSocketAddress peer,
            final boolean natTraversal) {
        if (!unknownSpiLimiter_.tryAcquire(peer, scheduler_.now())) {
            return;
        }

        final IkeHeader header = new IkeHeader(request.initiatorSpi(), request.responderSpi(), 0,
                IkeHeader.IKE_MAJOR_VERSION, 0, request.exchangeType(), IkeHeader.FLAG_RESPONSE, request.messageId(),
                0L);
        transport_.sendIke(IkeMessage.encode(header, ImmutableList.of(notifyPayload(
                NotifyPayload.of(NotifyType.INVALID_IKE_SPI)))), peer, natTraversal);
        stats_.countUnknownSpiNotify();
    }

}
