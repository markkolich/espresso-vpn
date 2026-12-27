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
import espresso.engine.crypto.Bytes;
import espresso.engine.crypto.KeyExchange;
import espresso.engine.ike.ExchangeType;
import espresso.engine.ike.IkeHeader;
import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.NotifyType;
import espresso.engine.ike.Payload;
import espresso.engine.ike.PayloadType;
import espresso.engine.ike.payload.KePayload;
import espresso.engine.ike.payload.NotifyPayload;
import espresso.engine.ike.payload.SaPayload;
import espresso.engine.ike.sa.IkeResponder.Settings;
import espresso.engine.ike.sa.IkeResponder.Stats;
import espresso.engine.ike.sa.IkeResponder.Transport;
import espresso.engine.loop.Scheduler;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;

import static espresso.engine.ike.sa.ResponderUtils.NONCE_LENGTH;
import static espresso.engine.ike.sa.ResponderUtils.groupBytes;
import static espresso.engine.ike.sa.ResponderUtils.hasNotify;
import static espresso.engine.ike.sa.ResponderUtils.hasValidNonceLength;
import static espresso.engine.ike.sa.ResponderUtils.natDetection;
import static espresso.engine.ike.sa.ResponderUtils.notifyPayload;
import static espresso.engine.ike.sa.ResponderUtils.responseHeader;
import static espresso.engine.ike.sa.ResponderUtils.unsupportedCritical;

/**
 * IKE_SA_INIT (RFC 7296 1.2): every payload is parsed, and the request checked against the
 * COOKIE, half-open and key exchange limits, before any Diffie-Hellman; then a new half-open IKE
 * SA waits for IKE_AUTH. A retransmitted request gets the same response again. Confined to the
 * event loop.
 */
final class IkeSaInitExchange {

    private static final Logger LOG = LoggerFactory.getLogger(IkeSaInitExchange.class);

    /**
     * How often, at most, a full half-open table is logged: under a flood it fills continually.
     */
    private static final long HALF_OPEN_FULL_LOG_INTERVAL_MILLIS = 60_000L;

    private static final long MILLIS_PER_SECOND = 1_000L;

    private final ExchangeContext context_;
    private final Settings settings_;
    private final SaRegistry registry_;
    private final Transport transport_;
    private final Scheduler scheduler_;
    private final Stats stats_;
    private final IkeCookies cookies_;
    // Diffie-Hellman key exchanges for IKE_SA_INIT, the one costly thing open to anyone.
    private final KeyExchangeLimiter keyExchanges_;

    // When a full half-open table was last logged, and how many SAs were evicted since.
    private long halfOpenFullLoggedAt_;
    private long evictedSinceLogged_;

    /* package */ IkeSaInitExchange(
            final ExchangeContext context) {
        halfOpenFullLoggedAt_ = Long.MIN_VALUE;

        context_ = context;
        settings_ = context.getSettings();
        registry_ = context.getRegistry();
        transport_ = context.getTransport();
        scheduler_ = context.getScheduler();
        stats_ = context.getStats();
        cookies_ = new IkeCookies(context.getScheduler());
        keyExchanges_ = new KeyExchangeLimiter(settings_.keyExchangeRate(), settings_.keyExchangeRatePerAddress(),
                context.getKnownSources());
    }

    /* package */ void onIkeSaInit(
            final IkeMessage.Received received,
            final InetSocketAddress peer,
            final boolean natTraversal) {
        final IkeHeader header = received.header();
        final Optional<IkeSa> existing = registry_.findHalfOpen(header.initiatorSpi(), peer);
        if (existing.isPresent()) {
            onRetransmission(existing.get(), received, peer, natTraversal);
            return;
        }

        final IkeMessage request = received.plain();
        final Optional<Payload> sa = request.first(PayloadType.SA);
        final Optional<Payload> ke = request.first(PayloadType.KE);
        final Optional<Payload> nonce = request.first(PayloadType.NONCE);
        if (sa.isEmpty() || ke.isEmpty() || nonce.isEmpty()) {
            context_.drop("IKE_SA_INIT without SA, KE and Nonce payloads", peer);
            return;
        }

        // Every payload parsed before anything is spent on the request: one that fails to parse is
        // dropped here, not after it took a key exchange from its address's allowance, evicted a
        // half-open SA and cost a Diffie-Hellman (as a malformed Notify did).
        final List<NotifyPayload> notifies = request.notifies();
        final KePayload kei = KePayload.parse(ke.get().body());
        final SaPayload offered = SaPayload.parse(sa.get().body());
        final OptionalInt critical = unsupportedCritical(request);
        if (critical.isPresent()) {
            sendInitError(header, peer, natTraversal, NotifyPayload.of(NotifyType.UNSUPPORTED_CRITICAL_PAYLOAD,
                    new byte[] {(byte) critical.getAsInt()}));
            return;
        }

        final byte[] nonceI = nonce.get().body();
        if (!hasValidNonceLength(nonceI)) {
            context_.drop("IKE_SA_INIT nonce of " + nonceI.length + " bytes", peer);
            return;
        }

        // Under load, or past this address's allowance: answer statelessly, before any
        // Diffie-Hellman. A real client retries with the cookie; a spoofed source never sees it.
        final InetAddress address = peer.getAddress();
        final boolean busy = isBusy(address);
        final boolean cookieVerified = busy && cookies_.hasValidCookie(request, nonceI, peer);
        if (busy && !cookieVerified) {
            stats_.countCookieSent();
            sendInitError(header, peer, natTraversal, NotifyPayload.of(NotifyType.COOKIE,
                    cookies_.cookieFor(nonceI, peer, header.initiatorSpi())));
            return;
        }

        final ProposalSelector.Selection<IkeSuite> selection = ProposalSelector.selectIke(offered, kei.group(), false);
        if (!selection.isSelected()) {
            refuseProposal(header, peer, natTraversal, kei, selection);
            return;
        }

        if (cookieVerified && registry_.halfOpenCount(address, true) >= settings_.halfOpenPerAddress()) {
            // Hosts that answer cookies are still only one network: they may not take every slot.
            context_.drop("too many half-open IKE SAs from the network of " + address, peer);
            return;
        }

        final IkeSuite suite = selection.suite();
        // Before any Diffie-Hellman work: a value that could never work costs nothing, and the
        // work itself is rationed (see KeyExchangeLimiter). Refused the other way round, a flood
        // of invalid values cost a key pair each yet never counted as half-open, so it never
        // brought on COOKIEs.
        if (!KeyExchange.isValidPublicValue(suite.dhGroup(), kei.data())) {
            context_.drop("invalid KE public value for DH group " + suite.dhGroup(), peer);
            return;
        }

        if (admit(peer, cookieVerified)) {
            respond(received, peer, natTraversal, selection, kei, nonceI, notifies, cookieVerified);
        }
    }

    /**
     * Whether {@code peer}'s IKE_SA_INIT gets a half-open slot and a key exchange: refused (and
     * dropped) when every slot is taken by IKE SAs too young to evict, or past the key exchange
     * limits. A slot is found before a key exchange is spent on one; when every slot is taken, one
     * is evicted only once the key exchange is granted.
     */
    private boolean admit(
            final InetSocketAddress peer,
            final boolean cookieVerified) {
        final boolean full = registry_.halfOpenCount() >= settings_.halfOpenLimit();
        final Optional<IkeSa> evictable = full
                ? registry_.evictableHalfOpen(scheduler_.now() - SaRegistry.MIN_EVICTION_AGE_MILLIS)
                : Optional.empty();
        if (full && evictable.isEmpty()) {
            stats_.countHalfOpenRefused();
            context_.drop("every half-open IKE SA slot is taken, none long enough to evict", peer);
            return false;
        }

        final InetAddress address = peer.getAddress();
        final long now = scheduler_.now();
        final KeyExchangeLimiter.Outcome outcome = keyExchanges_.tryAcquire(address, cookieVerified, now);
        if (outcome == KeyExchangeLimiter.Outcome.CEILING_REFUSED) {
            stats_.countKeyExchangeCeilingRefused();
            context_.drop("too many key exchanges overall", peer);
            return false;
        } else if (outcome == KeyExchangeLimiter.Outcome.NETWORK_REFUSED) {
            context_.drop("too many key exchanges from the network of " + address, peer);
            return false;
        }

        evictable.ifPresent(evicted -> evict(evicted, peer));
        return true;
    }

    /**
     * Answers an IKE_SA_INIT for a half-open IKE SA that already exists.
     */
    private void onRetransmission(
            final IkeSa existing,
            final IkeMessage.Received received,
            final InetSocketAddress peer,
            final boolean natTraversal) {
        if (Arrays.equals(existing.getInitRequest(), received.bytes())) {
            // A retransmission: answer exactly as before, a bounded number of times.
            if (existing.answerRetransmission()) {
                transport_.sendIke(existing.getLastResponse(), peer, natTraversal);
            } else {
                context_.drop("IKE_SA_INIT retransmitted too often", peer);
            }
        } else {
            context_.drop("a different IKE_SA_INIT for a known initiator SPI", peer);
        }
    }

    /**
     * Whether to answer statelessly with a COOKIE: under load, or past {@code address}'s
     * allowance.
     */
    private boolean isBusy(
            final InetAddress address) {
        return registry_.halfOpenCount() >= settings_.cookieThreshold()
                || registry_.halfOpenCount(address, false) >= settings_.halfOpenPerAddress()
                || keyExchanges_.isBusy(scheduler_.now());
    }

    /**
     * Refuses an IKE_SA_INIT none of whose proposals is acceptable: with the DH group to use, if
     * only its group was wrong.
     */
    private void refuseProposal(
            final IkeHeader header,
            final InetSocketAddress peer,
            final boolean natTraversal,
            final KePayload kei,
            final ProposalSelector.Selection<IkeSuite> selection) {
        if (selection.invalidKeGroup() != 0) {
            LOG.debug("IKE_SA_INIT from {} used DH group {}; asking for {}", peer, kei.group(),
                    selection.invalidKeGroup());
            sendInitError(header, peer, natTraversal, NotifyPayload.of(NotifyType.INVALID_KE_PAYLOAD,
                    groupBytes(selection.invalidKeGroup())));
        } else {
            LOG.info("No acceptable IKE proposal from {}", peer);
            sendInitError(header, peer, natTraversal, NotifyPayload.of(NotifyType.NO_PROPOSAL_CHOSEN));
        }
    }

    /**
     * Evicts a half-open IKE SA to make room for {@code newcomer}'s, when every slot is taken: one
     * {@link SaRegistry#evictableHalfOpen} chose, at least {@link SaRegistry#MIN_EVICTION_AGE_MILLIS} old,
     * from the network holding the most. Refusing every newcomer instead would let a few hosts
     * that answer COOKIEs hold every slot, renewing each as it expired, and keep every device from
     * connecting. Logged at most once a minute, with how many were evicted since.
     */
    private void evict(
            final IkeSa evicted,
            final InetSocketAddress newcomer) {
        stats_.countHalfOpenEvicted();
        evictedSinceLogged_++;
        final long now = scheduler_.now();
        final boolean first = halfOpenFullLoggedAt_ == Long.MIN_VALUE;
        if (first || now - halfOpenFullLoggedAt_ >= HALF_OPEN_FULL_LOG_INTERVAL_MILLIS) {
            final String since = first ? "" : " in the last " + (now - halfOpenFullLoggedAt_) / MILLIS_PER_SECOND + "s";
            LOG.warn("All {} half-open IKE SA slots are taken: evicting {} for {}; {} evicted{}. Many may mean"
                    + " someone is holding the slots on purpose", settings_.halfOpenLimit(), evicted.getInitPeer(),
                    newcomer, evictedSinceLogged_, since);
            halfOpenFullLoggedAt_ = now;
            evictedSinceLogged_ = 0;
        }

        LOG.debug("Evicting half-open {} for {}", evicted, newcomer);
        context_.delete(evicted);
    }

    /**
     * Answers an IKE_SA_INIT that passed every check: the Diffie-Hellman, and a new half-open IKE
     * SA, waiting for IKE_AUTH.
     */
    private void respond(
            final IkeMessage.Received received,
            final InetSocketAddress peer,
            final boolean natTraversal,
            final ProposalSelector.Selection<IkeSuite> selection,
            final KePayload kei,
            final byte[] nonceI,
            final List<NotifyPayload> notifies,
            final boolean cookieVerified) {
        final IkeHeader header = received.header();
        final IkeSuite suite = selection.suite();
        final KeyExchange keyExchange = KeyExchange.generate(suite.dhGroup());
        final byte[] sharedSecret = keyExchange.computeSharedSecret(kei.data());
        final byte[] nonceR = Bytes.random(NONCE_LENGTH);
        final long spiI = header.initiatorSpi();
        final long spiR = registry_.newResponderSpi();

        final int proposalNumber = selection.proposal().number();
        final List<Payload> payloads = Lists.newArrayList();
        payloads.add(Payload.of(PayloadType.SA, new SaPayload(ImmutableList.of(new SaPayload.Proposal(
                proposalNumber, SaPayload.PROTOCOL_IKE, new byte[0], suite.transforms()))).encode()));
        payloads.add(Payload.of(PayloadType.KE, new KePayload(suite.dhGroup(), keyExchange.getPublicValue()).encode()));
        payloads.add(Payload.of(PayloadType.NONCE, nonceR));
        if (hasNotify(notifies, NotifyType.NAT_DETECTION_DESTINATION_IP)) {
            payloads.addAll(natDetection(spiI, spiR, peer));
        }

        // RFC 8784 3: agree to a post-quantum preshared key only if any client has one.
        final boolean ppkOffered = settings_.ppkConfigured() && hasNotify(notifies, NotifyType.USE_PPK);
        if (ppkOffered) {
            payloads.add(notifyPayload(NotifyPayload.of(NotifyType.USE_PPK)));
        }

        final byte[] response = IkeMessage.encode(responseHeader(spiI, spiR, ExchangeType.IKE_SA_INIT, 0L), payloads);
        final IkeKeys keys = IkeKeys.derive(suite, sharedSecret, nonceI, nonceR, spiI, spiR);
        final IkeSa ikeSa = new IkeSa(spiI, spiR, suite, keys,
                nonceI, nonceR, received.bytes(), response, peer, natTraversal, IkeSa.State.INIT_DONE,
                scheduler_.now());
        ikeSa.recordResponse(0L, received.bytes(), response);
        ikeSa.setCookieVerified(cookieVerified);
        ikeSa.setPpkOffered(ppkOffered);
        registry_.addHalfOpen(ikeSa);
        ikeSa.setHalfOpenTimer(scheduler_.schedule(settings_.halfOpenTimeoutMillis(), () -> {
            if (ikeSa.getState() == IkeSa.State.INIT_DONE) {
                LOG.debug("{} never completed IKE_AUTH", ikeSa);
                context_.delete(ikeSa);
            }
        }));

        LOG.debug("IKE_SA_INIT from {}: {}", peer, suite);
        transport_.sendIke(response, peer, natTraversal);
    }

    private void sendInitError(
            final IkeHeader request,
            final InetSocketAddress peer,
            final boolean natTraversal,
            final NotifyPayload notify) {
        final byte[] response = IkeMessage.encode(
                responseHeader(request.initiatorSpi(), 0L, ExchangeType.IKE_SA_INIT, 0L),
                ImmutableList.of(notifyPayload(notify)));
        transport_.sendIke(response, peer, natTraversal);
    }

}
