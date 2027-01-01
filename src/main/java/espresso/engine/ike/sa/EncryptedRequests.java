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
import espresso.engine.crypto.PacketCipher;
import espresso.engine.ike.ExchangeType;
import espresso.engine.ike.IkeHeader;
import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.NotifyType;
import espresso.engine.ike.payload.NotifyPayload;
import espresso.engine.ike.sa.IkeResponder.Transport;
import espresso.engine.loop.Scheduler;

import javax.annotation.Nullable;
import java.net.InetSocketAddress;
import java.util.Optional;
import java.util.OptionalInt;

import static espresso.engine.ike.sa.ResponderUtils.notifyPayload;
import static espresso.engine.ike.sa.ResponderUtils.responseHeader;
import static espresso.engine.ike.sa.ResponderUtils.unsupportedCritical;

/**
 * The requests of an {@link IkeResponder} after IKE_SA_INIT, all encrypted: each is matched to
 * its IKE SA and message ID, a retransmission answered from the cache, and anything else
 * decrypted and handed to its exchange ({@link IkeAuthExchange}, {@link CreateChildSaExchange},
 * {@link InformationalExchange}), whose response is encrypted, cached and sent. Confined to the
 * event loop.
 */
final class EncryptedRequests {

    private final ExchangeContext context_;
    private final SaRegistry registry_;
    private final Transport transport_;
    private final Scheduler scheduler_;
    private final UnknownSpiNotifier notifier_;
    private final IkeAuthExchange auth_;
    private final CreateChildSaExchange createChildSa_;
    private final InformationalExchange informational_;

    /* package */ EncryptedRequests(
            final ExchangeContext context,
            final UnknownSpiNotifier notifier) {
        context_ = context;
        registry_ = context.getRegistry();
        transport_ = context.getTransport();
        scheduler_ = context.getScheduler();
        notifier_ = notifier;
        auth_ = new IkeAuthExchange(context);
        createChildSa_ = new CreateChildSaExchange(context);
        informational_ = new InformationalExchange(context);
    }

    /* package */ void onEncryptedRequest(
            final IkeMessage.Received received,
            final InetSocketAddress peer,
            final boolean natTraversal) {
        final IkeHeader header = received.header();
        final Optional<IkeSa> found = registry_.findByResponderSpi(header.responderSpi());
        if (found.isEmpty() || found.get().getInitiatorSpi() != header.initiatorSpi()) {
            context_.drop("unknown IKE SPI", peer);
            if (received.isEncrypted() && header.responderSpi() != 0L) {
                notifier_.notifyInvalidIkeSpi(header, peer, natTraversal);
            }

            return;
        }

        final IkeSa sa = found.get();
        if (sa.isRetransmission(header.messageId(), received.bytes())) {
            // A retransmitted request: bitwise identical to one already answered (RFC 7296 2.1),
            // which authenticated then. Anything else with that message ID falls through and is
            // dropped, so nobody holding the keys can bounce the cached response (the bigger
            // IKE_SA_INIT one, say) at a forged address with a small message. Message 0's request
            // was IKE_SA_INIT, which never comes this way. And only a bounded number of times.
            sa.getTrace().repeated(scheduler_.now());
            if (sa.answerRetransmission()) {
                transport_.sendIke(sa.getLastResponse(), peer, natTraversal);
            } else {
                context_.drop("message ID " + header.messageId() + " retransmitted too often", peer);
            }

            return;
        }

        if (header.messageId() != sa.getExpectedMessageId()) {
            sa.getTrace().outOfTurn();
            context_.drop("message ID " + header.messageId() + ", expected " + sa.getExpectedMessageId(), peer);
            return;
        }

        if (!received.isEncrypted()) {
            context_.drop("unencrypted " + header.exchangeType() + " request", peer);
            return;
        }

        final PacketCipher inbound = sa.getKeys().inbound();
        final IkeMessage request = received.decrypt(inbound);
        // Where the client was before this request, so a MOBIKE update can tell a real move from
        // the same address re-announced (which iOS does routinely).
        final InetSocketAddress previousPeer = sa.getPeer();
        sa.updatePeer(peer, natTraversal, scheduler_.now());

        final Response response = dispatch(sa, header, request, previousPeer);
        if (response == null) {
            context_.drop("unexpected exchange " + header.exchangeType() + " in state " + sa.getState(), peer);
            return;
        }

        final ExchangeType exchange = ExchangeType.of(header.exchangeType()).orElseThrow();
        final IkeHeader responseHeader = responseHeader(sa.getInitiatorSpi(), sa.getResponderSpi(),
                exchange, header.messageId());
        final PacketCipher outbound = sa.getKeys().outbound();
        final byte[] bytes = IkeMessage.encodeEncrypted(responseHeader, response.payloads(), outbound);
        sa.recordResponse(header.messageId(), received.bytes(), bytes);
        sa.getTrace().answered(exchange, scheduler_.now());
        transport_.sendIke(bytes, sa.getPeer(), sa.isNatTraversal());
        if (response.afterSend() != null) {
            response.afterSend().run();
        }
    }

    @Nullable
    private Response dispatch(
            final IkeSa sa,
            final IkeHeader header,
            final IkeMessage request,
            final InetSocketAddress previousPeer) {
        // An exchange type we don't know is dropped first: answering its critical payloads
        // would need a response header for an exchange type that has none.
        final Optional<ExchangeType> exchange = header.getExchangeType();
        if (exchange.isEmpty()) {
            return null;
        }

        final OptionalInt critical = unsupportedCritical(request);
        if (critical.isPresent()) {
            return Response.of(ImmutableList.of(notifyPayload(NotifyPayload.of(NotifyType.UNSUPPORTED_CRITICAL_PAYLOAD,
                    new byte[] {(byte) critical.getAsInt()}))));
        }

        return switch (exchange.get()) {
            case IKE_AUTH -> sa.getState() == IkeSa.State.INIT_DONE ? auth_.onIkeAuth(sa, request) : null;
            case CREATE_CHILD_SA -> sa.getState() == IkeSa.State.ESTABLISHED
                    ? createChildSa_.onCreateChildSa(sa, request) : null;
            case INFORMATIONAL -> sa.getState() == IkeSa.State.ESTABLISHED || sa.getState() == IkeSa.State.REKEYED
                    ? informational_.onInformational(sa, request, previousPeer) : null;
            default -> null;
        };
    }

}
