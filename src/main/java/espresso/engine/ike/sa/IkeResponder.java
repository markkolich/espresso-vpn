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

import espresso.engine.crypto.CryptoException;
import espresso.engine.ike.ExchangeType;
import espresso.engine.ike.IkeHeader;
import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.IkeParseException;
import espresso.engine.loop.Scheduler;
import espresso.engine.net.AddressPool;
import espresso.engine.net.Cidr;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetSocketAddress;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.Function;
import java.util.function.IntConsumer;
import java.util.function.Predicate;

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * The IKEv2 responder (RFC 7296): IKE_SA_INIT, IKE_AUTH with pre-shared keys, CREATE_CHILD_SA
 * rekeys of Child and IKE SAs, and INFORMATIONAL (liveness, Delete, MOBIKE address updates).
 *
 * <p>Espresso never initiates exchanges; it only answers. That keeps the state machine small:
 * each IKE SA expects exactly one request at a time (window size 1), caches its last response,
 * and re-sends it when the client retransmits.
 *
 * <p>Two choices make the iOS client behave predictably:
 * <ul>
 *   <li>NAT detection always reports that the responder is behind a NAT, so every client moves
 *   to UDP 4500 and sends ESP UDP-encapsulated, which is the only ESP Espresso can receive
 *   without kernel help (RFC 3948).</li>
 *   <li>Traffic selectors are narrowed to IPv4: the client's virtual address on one side and
 *   the configured routes on the other, {@code 0.0.0.0/0} for a full tunnel or a few networks
 *   for a split one.</li>
 * </ul>
 *
 * <p>Confined to the event loop.
 */
public final class IkeResponder {

    private static final Logger LOG = LoggerFactory.getLogger(IkeResponder.class);

    /**
     * How often, at most, a message that hit a bug is logged with its stack trace.
     */
    private static final long BUG_LOG_INTERVAL_MILLIS = 60_000L;

    private final SaRegistry registry_;
    private final Scheduler scheduler_;
    private final Stats stats_;
    private final ExchangeContext context_;
    private final UnknownSpiNotifier notifier_;
    private final IkeSaInitExchange saInit_;
    private final EncryptedRequests encrypted_;

    private long bugLoggedAt_;
    private long bugsSinceLogged_;

    /**
     * Sends an IKE message to the client.
     */
    @FunctionalInterface
    public interface Transport {

        void sendIke(
                final byte[] message,
                final InetSocketAddress to,
                final boolean natTraversal);

    }

    /**
     * Told what happens to clients, for the activity log and per-client metrics. Called on the
     * event loop.
     */
    public interface Listener {

        Listener NONE = new Listener() {
        };

        /**
         * {@code sa} has just authenticated and is established.
         */
        default void connected(
                final IkeSa sa) {
        }

        /**
         * IKE_AUTH from {@code peer} claiming {@code identity} failed; the identity is whatever
         * the peer sent, so possibly not a configured client.
         */
        default void authenticationFailed(
                final String identity,
                final InetSocketAddress peer) {
        }

        /**
         * An established {@code sa} is gone, for {@code reason}. Not called for SAs a rekey
         * replaced, which the client never sees go.
         */
        default void closed(
                final IkeSa sa,
                final Closed reason) {
        }

        /**
         * {@code sa}'s client moved from {@code from} to its current address (MOBIKE).
         */
        default void moved(
                final IkeSa sa,
                final InetSocketAddress from) {
        }

    }

    /**
     * Why an established IKE SA went away.
     */
    public enum Closed {

        /**
         * The client deleted it: it disconnected.
         */
        DISCONNECTED,
        /**
         * Not heard from for {@code idle-timeout}.
         */
        TIMED_OUT,
        /**
         * The client connected again (INITIAL_CONTACT), or held too many IKE SAs.
         */
        REPLACED,
        /**
         * The client was disabled ({@link #disconnect}).
         */
        DISABLED

    }

    /**
     * Responder settings.
     *
     * <p>{@code serverIdentity}: our IDr, which must equal the profile's RemoteIdentifier.
     * {@code psks}: the pre-shared key for a client identity (IDi), if the client is known.
     * {@code mobike}: whether to agree to MOBIKE (RFC 4555). {@code halfOpenLimit}: the most IKE
     * SAs allowed to wait for IKE_AUTH at once; past it, a new one evicts the one that has waited
     * longest. {@code halfOpenTimeoutMillis}: how long an IKE SA may wait for IKE_AUTH.
     * {@code idleTimeoutMillis}: how long an established IKE SA may go without hearing from the
     * client (IKE or ESP) before it is deleted. {@code dnsServer}: the DNS server handed out in the
     * CP payload. {@code cookieThreshold}: once this many IKE SAs are half-open, a new IKE_SA_INIT
     * must first return a COOKIE (RFC 7296 2.6), which a spoofed source cannot.
     * {@code halfOpenPerAddress}: the most half-open IKE SAs one source IP may hold without
     * answering a COOKIE, and again the most it may hold that did. {@code routes}: what TSr is
     * narrowed to: {@code 0.0.0.0/0} for a full tunnel, or the split tunnel's networks plus the
     * pool. {@code ppks}: the post-quantum preshared key (RFC 8784) for a client identity, if it
     * has one. {@code ppkConfigured}: whether any client has one, and so whether to agree to
     * USE_PPK. {@code disabled}: whether a client identity is disabled: it is refused even with the
     * right keys; read on the event loop.
     */
    public record Settings(
            String serverIdentity,
            Function<String, Optional<byte[]>> psks,
            boolean mobike,
            int halfOpenLimit,
            long halfOpenTimeoutMillis,
            long idleTimeoutMillis,
            int dnsServer,
            int cookieThreshold,
            int halfOpenPerAddress,
            List<Cidr> routes,
            Function<String, Optional<Ppk>> ppks,
            boolean ppkConfigured,
            int keyExchangeRate,
            int keyExchangeRatePerAddress,
            Predicate<String> disabled) {

        public Settings {
            checkNotNull(serverIdentity, "Server identity cannot be null.");
            checkNotNull(psks, "Psks cannot be null.");
            checkNotNull(routes, "Routes cannot be null.");
            checkNotNull(ppks, "Ppks cannot be null.");
            checkNotNull(disabled, "Disabled cannot be null.");
        }

    }

    /**
     * A client's post-quantum preshared key (RFC 8784).
     *
     * <p>{@code required}: whether the client must use it: true refuses to authenticate it without.
     */
    public record Ppk(
            byte[] key,
            boolean required) {

        public Ppk {
            checkNotNull(key, "Key cannot be null.");
        }

    }

    /**
     * Counters, read by the status API from any thread.
     */
    public static final class Stats {

        private final LongAdder established_;
        private final LongAdder authFailures_;
        private final LongAdder dropped_;
        private final LongAdder rekeys_;
        private final LongAdder rekeysRefused_;
        private final LongAdder cookiesSent_;
        private final LongAdder unknownSpiNotifies_;
        private final LongAdder halfOpenEvicted_;
        private final LongAdder halfOpenRefused_;
        private final LongAdder keyExchangeCeilingRefused_;

        public Stats() {
            established_ = new LongAdder();
            authFailures_ = new LongAdder();
            dropped_ = new LongAdder();
            rekeys_ = new LongAdder();
            rekeysRefused_ = new LongAdder();
            cookiesSent_ = new LongAdder();
            unknownSpiNotifies_ = new LongAdder();
            halfOpenEvicted_ = new LongAdder();
            halfOpenRefused_ = new LongAdder();
            keyExchangeCeilingRefused_ = new LongAdder();
        }

        public long getEstablished() {
            return established_.sum();
        }

        public long getAuthFailures() {
            return authFailures_.sum();
        }

        public long getDropped() {
            return dropped_.sum();
        }

        public long getRekeys() {
            return rekeys_.sum();
        }

        /**
         * CREATE_CHILD_SA requests refused because their device was rekeying too often.
         */
        public long getRekeysRefused() {
            return rekeysRefused_.sum();
        }

        public long getCookiesSent() {
            return cookiesSent_.sum();
        }

        /**
         * Half-open IKE SAs evicted to make room for a new one when every slot was taken.
         */
        public long getHalfOpenEvicted() {
            return halfOpenEvicted_.sum();
        }

        /**
         * IKE_SA_INIT requests refused because every half-open slot was taken by IKE SAs too young
         * to evict.
         */
        public long getHalfOpenRefused() {
            return halfOpenRefused_.sum();
        }

        /**
         * IKE_SA_INIT requests refused because every key exchange allowed in a second, COOKIE or
         * not, was already spent: what a flood that answers COOKIEs from many networks looks like.
         */
        public long getKeyExchangeCeilingRefused() {
            return keyExchangeCeilingRefused_.sum();
        }

        /**
         * INVALID_IKE_SPI and INVALID_SPI notifications sent for SAs Espresso doesn't know, e.g.
         * to clients still connected to it from before a restart.
         */
        public long getUnknownSpiNotifies() {
            return unknownSpiNotifies_.sum();
        }

        /* package */ void countEstablished() {
            established_.increment();
        }

        /* package */ void countAuthFailure() {
            authFailures_.increment();
        }

        /* package */ void countDropped() {
            dropped_.increment();
        }

        /* package */ void countRekey() {
            rekeys_.increment();
        }

        /* package */ void countRekeyRefused() {
            rekeysRefused_.increment();
        }

        /* package */ void countCookieSent() {
            cookiesSent_.increment();
        }

        /* package */ void countUnknownSpiNotify() {
            unknownSpiNotifies_.increment();
        }

        /* package */ void countHalfOpenEvicted() {
            halfOpenEvicted_.increment();
        }

        /* package */ void countHalfOpenRefused() {
            halfOpenRefused_.increment();
        }

        /* package */ void countKeyExchangeCeilingRefused() {
            keyExchangeCeilingRefused_.increment();
        }

    }

    /**
     * Creates a responder.
     *
     * <p>{@code clientGone}: called with a virtual IP whose client is gone, so the network stack
     * can drop its flows.
     */
    public IkeResponder(
            final Settings settings,
            final SaRegistry registry,
            final AddressPool pool,
            final Transport transport,
            final Scheduler scheduler,
            final IntConsumer clientGone,
            final Listener listener) {
        stats_ = new Stats();
        bugLoggedAt_ = Long.MIN_VALUE;

        registry_ = registry;
        scheduler_ = scheduler;
        context_ = new ExchangeContext(settings, registry, pool, transport, scheduler, clientGone, listener, stats_);
        notifier_ = new UnknownSpiNotifier(context_);
        saInit_ = new IkeSaInitExchange(context_);
        encrypted_ = new EncryptedRequests(context_, notifier_);
    }

    public Stats getStats() {
        return stats_;
    }

    /**
     * Handles one IKE message (without any non-ESP marker) from {@code peer}.
     */
    public void onMessage(
            final byte[] message,
            final InetSocketAddress peer,
            final boolean natTraversal) {
        try {
            final IkeMessage.Received received = IkeMessage.parse(message);
            final IkeHeader header = received.header();
            if (header.majorVersion() != IkeHeader.IKE_MAJOR_VERSION || header.isResponse()
                    || !header.isInitiator()) {
                context_.drop("not a request from an initiator", peer);
                return;
            }

            if (header.initiatorSpi() == 0L) {
                context_.drop("initiator SPI of zero", peer);
                return;
            }

            if (header.exchangeType() == ExchangeType.IKE_SA_INIT.getValue()) {
                if (header.responderSpi() == 0L && header.messageId() == 0L) {
                    saInit_.onIkeSaInit(received, peer, natTraversal);
                } else {
                    context_.drop("IKE_SA_INIT with a responder SPI or message ID", peer);
                }

                return;
            }

            encrypted_.onEncryptedRequest(received, peer, natTraversal);
        } catch (final IkeParseException | CryptoException e) {
            context_.drop(e.getMessage(), peer);
        } catch (final RuntimeException e) {
            // A bug, not hostile input we anticipated: drop the message rather than let it reach
            // the listener, and say so loudly.
            stats_.dropped_.increment();
            logBug(peer, e);
        }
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
    public void onUnknownEsp(
            final int spi,
            final InetSocketAddress peer,
            final int length) {
        notifier_.onUnknownEsp(spi, peer, length);
    }

    /**
     * Deletes an IKE SA and its Child SAs, releasing its virtual IP unless a rekeyed replacement
     * now owns it.
     */
    public void delete(
            final IkeSa sa) {
        context_.delete(sa);
    }

    /**
     * Deletes every IKE SA of {@code identity}, with their Child SAs, virtual IPs and flows, as
     * {@link Closed#DISABLED}. Espresso never initiates exchanges, so the client isn't told: it
     * finds out from its liveness checks, or sooner from the unprotected INVALID_IKE_SPI and
     * INVALID_SPI hints its next packets get. On the event loop.
     *
     * <p>Returns how many IKE SAs were deleted.
     */
    public int disconnect(
            final String identity) {
        final List<IkeSa> sas = registry_.findActive(identity);
        for (final IkeSa sa : sas) {
            context_.close(sa, Closed.DISABLED);
        }

        return sas.size();
    }

    /**
     * Logs a message that hit a bug, with its stack trace, at most once a minute, with how many
     * more there were since: whoever found it could otherwise repeat it to flood the log.
     */
    private void logBug(
            final InetSocketAddress peer,
            final RuntimeException e) {
        final long now = scheduler_.now();
        if (bugLoggedAt_ != Long.MIN_VALUE && now - bugLoggedAt_ < BUG_LOG_INTERVAL_MILLIS) {
            bugsSinceLogged_++;
            return;
        }

        if (bugsSinceLogged_ > 0L) {
            LOG.warn("Failed to handle IKE message from {} ({} more since the last one logged)", peer,
                    bugsSinceLogged_, e);
        } else {
            LOG.warn("Failed to handle IKE message from {}", peer, e);
        }

        bugLoggedAt_ = now;
        bugsSinceLogged_ = 0L;
    }

}
