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
import com.google.common.collect.Lists;
import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.NotifyType;
import espresso.engine.ike.Payload;
import espresso.engine.ike.PayloadType;
import espresso.engine.ike.payload.DeletePayload;
import espresso.engine.ike.payload.NotifyPayload;
import espresso.engine.ike.payload.SaPayload;
import espresso.engine.ike.sa.IkeResponder.Closed;
import espresso.engine.ike.sa.IkeResponder.Listener;
import espresso.util.Logs;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetSocketAddress;
import java.util.List;
import java.util.Optional;

import static espresso.engine.ike.sa.ResponderUtils.natDetection;
import static espresso.engine.ike.sa.ResponderUtils.notifyPayload;

/**
 * INFORMATIONAL (RFC 7296 1.4): liveness checks, Deletes of the IKE SA or its Child SAs, and
 * MOBIKE address updates (RFC 4555), with COOKIE2 echoed. Confined to the event loop.
 */
final class InformationalExchange {

    private static final Logger LOG = LoggerFactory.getLogger(InformationalExchange.class);

    /**
     * COOKIE2's length (RFC 4555 3.5): it is echoed back, so a longer one would only make the
     * response, cached for retransmission, bigger.
     */
    private static final int MIN_COOKIE2_LENGTH = 8;
    private static final int MAX_COOKIE2_LENGTH = 64;

    private final ExchangeContext context_;
    private final Listener listener_;

    /* package */ InformationalExchange(
            final ExchangeContext context) {
        context_ = context;
        listener_ = context.getListener();
    }

    /* package */ Response onInformational(
            final IkeSa sa,
            final IkeMessage request,
            final InetSocketAddress previousPeer) {
        final Optional<NotifyPayload> cookie2 = request.findNotify(NotifyType.COOKIE2);
        if (cookie2.isPresent() && (cookie2.get().data().length < MIN_COOKIE2_LENGTH
                || cookie2.get().data().length > MAX_COOKIE2_LENGTH)) {
            // Before anything changes, as for any malformed request.
            return Response.error(NotifyType.INVALID_SYNTAX);
        }

        // Every Delete parsed before any is acted on: a malformed one after a good one would
        // otherwise throw with the good one's Child SAs already removed, and no response recorded.
        final List<DeletePayload> deletes = request.all(PayloadType.DELETE).stream()
                .map(payload -> DeletePayload.parse(payload.body()))
                .collect(ImmutableList.toImmutableList());
        final List<Payload> payloads = Lists.newArrayList();
        Runnable afterSend = null;

        for (final DeletePayload delete : deletes) {
            if (delete.protocolId() == SaPayload.PROTOCOL_IKE) {
                LOG.info("{} disconnected", sa);
                afterSend = () -> context_.close(sa, Closed.DISCONNECTED);
            } else if (delete.protocolId() == SaPayload.PROTOCOL_ESP) {
                final List<Integer> ours = Lists.newArrayList();
                for (final int spi : delete.spis()) {
                    sa.getChildren().stream()
                            .filter(c -> c.getOutboundSpi() == spi)
                            .findFirst()
                            .ifPresent(child -> {
                                ours.add(child.getInboundSpi());
                                context_.removeChild(sa, child);
                            });
                }

                if (!ours.isEmpty()) {
                    payloads.add(Payload.of(PayloadType.DELETE,
                            new DeletePayload(SaPayload.PROTOCOL_ESP, ours).encode()));
                }
            }
        }

        if (sa.isMobike() && request.findNotify(NotifyType.UPDATE_SA_ADDRESSES).isPresent()) {
            // The peer address was already updated from this authenticated request. iOS re-announces
            // an unchanged address routinely (on wake, Wi-Fi roaming, path checks): only a real move
            // is worth an INFO line.
            if (sa.getPeer().equals(previousPeer)) {
                LOG.debug("{} confirmed its address {} (MOBIKE)", Logs.safe(sa.getIdentity()), sa.getPeer());
            } else {
                LOG.info("{} moved from {} to {} (MOBIKE)", Logs.safe(sa.getIdentity()), previousPeer, sa.getPeer());
                final long now = context_.getScheduler().now();
                sa.moved(previousPeer, now);
                listener_.moved(sa, previousPeer);
            }

            payloads.addAll(natDetection(sa.getInitiatorSpi(), sa.getResponderSpi(), sa.getPeer()));
        }

        cookie2.ifPresent(cookie -> payloads.add(notifyPayload(cookie)));

        return new Response(payloads, afterSend);
    }

}
