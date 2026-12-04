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

package espresso.engine.ike.sa;

import com.google.common.collect.ImmutableList;
import com.google.common.collect.Lists;
import espresso.engine.crypto.Bytes;
import espresso.engine.crypto.CryptoException;
import espresso.engine.crypto.KeyExchange;
import espresso.engine.crypto.PrfAlgorithm;
import espresso.engine.ike.ExchangeType;
import espresso.engine.ike.IkeHeader;
import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.IkeParseException;
import espresso.engine.ike.NotifyType;
import espresso.engine.ike.Payload;
import espresso.engine.ike.PayloadType;
import espresso.engine.ike.payload.AuthPayload;
import espresso.engine.ike.payload.CpPayload;
import espresso.engine.ike.payload.DeletePayload;
import espresso.engine.ike.payload.IdPayload;
import espresso.engine.ike.payload.KePayload;
import espresso.engine.ike.payload.NotifyPayload;
import espresso.engine.ike.payload.SaPayload;
import espresso.engine.ike.payload.TsPayload;
import espresso.engine.ike.payload.TsPayload.TrafficSelector;
import espresso.engine.loop.Scheduler;
import espresso.engine.net.AddressPool;
import espresso.engine.net.Cidr;
import espresso.engine.net.Ipv4;
import espresso.util.Logs;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.Function;
import java.util.function.IntConsumer;
import java.util.function.Predicate;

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

    private static final String MISMATCHED_SERVER_ID =
            "{} expects server identity '{}', but espresso.ike.server-id is '{}'; the client will reject us";

    private static final byte[] KEY_PAD = "Key Pad for IKEv2".getBytes(StandardCharsets.US_ASCII);

    private static final int NONCE_LENGTH = 32;
    private static final int MIN_NONCE_LENGTH = 16;
    private static final int MAX_NONCE_LENGTH = 256;

    /**
     * COOKIE2's length (RFC 4555 3.5): it is echoed back, so a longer one would only make the
     * response, cached for retransmission, bigger.
     */
    private static final int MIN_COOKIE2_LENGTH = 8;
    private static final int MAX_COOKIE2_LENGTH = 64;
    private static final int NAT_DETECTION_HASH_LENGTH = 20;
    private static final int ESP_SPI_LENGTH = 4;
    private static final int IKE_SPI_LENGTH = 8;

    /**
     * Each authenticated client may hold this many IKE SAs (counting ones just replaced by a
     * rekey); connecting again past it removes the oldest, so one client cannot drain the pool.
     */
    private static final int MAX_IKE_SAS_PER_CLIENT = 4;

    /**
     * Child SAs per IKE SA, counting ones a rekey has retired but the client has not yet deleted.
     * Espresso runs one tunnel per client, so a handful is plenty.
     */
    private static final int MAX_CHILD_SAS_PER_IKE_SA = 4;

    /**
     * CREATE_CHILD_SA requests a device may make at once, and then one each interval
     * ({@link RekeyLimiter}). Devices rekey once per SA lifetime, set in their profiles in minutes
     * to hours, so ten covers four SAs rekeying together with room to spare; a device rekeying in a
     * loop gets one Diffie-Hellman a minute.
     */
    private static final int REKEY_BURST = 10;
    private static final long REKEY_INTERVAL_MILLIS = 60_000L;

    /**
     * The most selectors in a narrowed TSr. A TS payload's count is one byte, and a client
     * offering many selectors must not multiply past it with many routes.
     */
    private static final int MAX_TRAFFIC_SELECTORS = 64;

    /**
     * PPK_ID types (RFC 8784 5.1).
     */
    private static final int PPK_ID_OPAQUE = 1;
    private static final int PPK_ID_FIXED = 2;

    /**
     * Stands in for the key of an unknown identity, so a failed IKE_AUTH costs the same work
     * whether or not the identity exists, and timing does not reveal which ones do.
     */
    private static final byte[] UNKNOWN_CLIENT_KEY = Bytes.random(32);

    private static final int COOKIE_VERSION_LENGTH = 1;
    private static final long COOKIE_SECRET_LIFETIME_MILLIS = 5 * 60_000L;

    /**
     * How long a rekeyed SA lingers if the client never deletes it.
     */
    private static final long REKEYED_LINGER_MILLIS = 60_000L;

    /**
     * How often, at most, a full half-open table is logged: under a flood it fills continually.
     */
    private static final long HALF_OPEN_FULL_LOG_INTERVAL_MILLIS = 60_000L;

    /**
     * How often, at most, a message that hit a bug is logged with its stack trace.
     */
    private static final long BUG_LOG_INTERVAL_MILLIS = 60_000L;

    private static final long MILLIS_PER_SECOND = 1_000L;

    /**
     * An unprotected INVALID_SPI hint, ESP's SPI included: header, Notify payload header, the
     * Notify's fixed fields and the 4 byte SPI, plus the non-ESP marker. Only an ESP packet at
     * least this long gets one, so a hint is never larger than what solicited it.
     */
    private static final int INVALID_SPI_HINT_LENGTH = IkeHeader.LENGTH + 4 + 4 + 4 + 4;

    private final Settings settings_;
    private final SaRegistry registry_;
    private final AddressPool pool_;
    private final Transport transport_;
    private final Scheduler scheduler_;
    private final IntConsumer clientGone_;
    private final Listener listener_;
    // Diffie-Hellman key exchanges for IKE_SA_INIT, the one costly thing open to anyone.
    private final KeyExchangeLimiter keyExchanges_;
    private final Stats stats_ = new Stats();
    private final NotifyLimiter unknownSpiLimiter_ = new NotifyLimiter(1_000L, 20);
    // CREATE_CHILD_SA requests per device, each of which may cost a Diffie-Hellman.
    private final RekeyLimiter rekeys_ = new RekeyLimiter(REKEY_BURST, REKEY_INTERVAL_MILLIS);

    // COOKIE secrets (RFC 7296 2.6): the current one and the one before, so a cookie handed out
    // just before a rotation still verifies.
    private byte[] cookieSecret_ = Bytes.random(32);
    private byte[] previousCookieSecret_ = cookieSecret_;
    private int cookieVersion_;
    private long cookieSecretCreatedAt_ = Long.MIN_VALUE;
    // When a full half-open table was last logged, and how many SAs were evicted since.
    private long halfOpenFullLoggedAt_ = Long.MIN_VALUE;
    private long bugLoggedAt_ = Long.MIN_VALUE;
    private long bugsSinceLogged_;
    private long evictedSinceLogged_;

    /**
     * Sends an IKE message to the client.
     */
    @FunctionalInterface
    public interface Transport {

        void sendIke(
                byte[] message,
                InetSocketAddress to,
                boolean natTraversal);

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
     * @param serverIdentity our IDr, which must equal the profile's RemoteIdentifier
     * @param psks the pre-shared key for a client identity (IDi), if the client is known
     * @param mobike whether to agree to MOBIKE (RFC 4555)
     * @param halfOpenLimit the most IKE SAs allowed to wait for IKE_AUTH at once; past it, a new
     *     one evicts the one that has waited longest
     * @param halfOpenTimeoutMillis how long an IKE SA may wait for IKE_AUTH
     * @param idleTimeoutMillis how long an established IKE SA may go without hearing from the
     *     client (IKE or ESP) before it is deleted
     * @param dnsServer the DNS server handed out in the CP payload
     * @param cookieThreshold once this many IKE SAs are half-open, a new IKE_SA_INIT must first
     *     return a COOKIE (RFC 7296 2.6), which a spoofed source cannot
     * @param halfOpenPerAddress the most half-open IKE SAs one source IP may hold without
     *     answering a COOKIE, and again the most it may hold that did
     * @param routes what TSr is narrowed to: {@code 0.0.0.0/0} for a full tunnel, or the split
     *     tunnel's networks plus the pool
     * @param ppks the post-quantum preshared key (RFC 8784) for a client identity, if it has one
     * @param ppkConfigured whether any client has one, and so whether to agree to USE_PPK
     * @param disabled whether a client identity is disabled: it is refused even with the right
     *     keys; read on the event loop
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

    }

    /**
     * A client's post-quantum preshared key (RFC 8784).
     *
     * @param key the key
     * @param required whether the client must use it: true refuses to authenticate it without
     */
    public record Ppk(
            byte[] key,
            boolean required) {

    }

    /**
     * Counters, read by the status API from any thread.
     */
    public static final class Stats {

        private final LongAdder established_ = new LongAdder();
        private final LongAdder authFailures_ = new LongAdder();
        private final LongAdder dropped_ = new LongAdder();
        private final LongAdder rekeys_ = new LongAdder();
        private final LongAdder rekeysRefused_ = new LongAdder();
        private final LongAdder cookiesSent_ = new LongAdder();
        private final LongAdder unknownSpiNotifies_ = new LongAdder();
        private final LongAdder halfOpenEvicted_ = new LongAdder();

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
         * INVALID_IKE_SPI and INVALID_SPI notifications sent for SAs Espresso doesn't know, e.g.
         * to clients still connected to it from before a restart.
         */
        public long getUnknownSpiNotifies() {
            return unknownSpiNotifies_.sum();
        }

    }

    /**
     * A response, and what to do once it has been sent.
     */
    private record Response(
            List<Payload> payloads,
            Runnable afterSend) {

        /* package */ static Response of(
                final List<Payload> payloads) {
            return new Response(payloads, null);
        }

        /* package */ static Response error(
                final int type) {
            return of(ImmutableList.of(notifyPayload(NotifyPayload.of(type))));
        }

    }

    /**
     * Creates a responder.
     *
     * @param clientGone called with a virtual IP whose client is gone, so the network stack can
     *     drop its flows
     */
    public IkeResponder(
            final Settings settings,
            final SaRegistry registry,
            final AddressPool pool,
            final Transport transport,
            final Scheduler scheduler,
            final IntConsumer clientGone,
            final Listener listener) {
        settings_ = settings;
        registry_ = registry;
        pool_ = pool;
        transport_ = transport;
        scheduler_ = scheduler;
        clientGone_ = clientGone;
        listener_ = listener;
        keyExchanges_ = new KeyExchangeLimiter(settings.keyExchangeRate(), settings.keyExchangeRatePerAddress());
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
                drop("not a request from an initiator", peer);
                return;
            }
            if (header.initiatorSpi() == 0L) {
                drop("initiator SPI of zero", peer);
                return;
            }
            if (header.exchangeType() == ExchangeType.IKE_SA_INIT.getValue()) {
                if (header.responderSpi() == 0L && header.messageId() == 0L) {
                    onIkeSaInit(received, peer, natTraversal);
                } else {
                    drop("IKE_SA_INIT with a responder SPI or message ID", peer);
                }
                return;
            }
            onEncryptedRequest(received, peer, natTraversal);
        } catch (final IkeParseException | CryptoException e) {
            drop(e.getMessage(), peer);
        } catch (final RuntimeException e) {
            // A bug, not hostile input we anticipated: drop the message rather than let it reach
            // the listener, and say so loudly.
            stats_.dropped_.increment();
            logBug(peer, e);
        }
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

    // IKE_SA_INIT

    private void onIkeSaInit(
            final IkeMessage.Received received,
            final InetSocketAddress peer,
            final boolean natTraversal) {
        final IkeHeader header = received.header();
        final Optional<IkeSa> existing = registry_.findHalfOpen(header.initiatorSpi(), peer);
        if (existing.isPresent()) {
            if (Arrays.equals(existing.get().getInitRequest(), received.bytes())) {
                // A retransmission: answer exactly as before, a bounded number of times.
                if (existing.get().answerRetransmission()) {
                    transport_.sendIke(existing.get().getLastResponse(), peer, natTraversal);
                } else {
                    drop("IKE_SA_INIT retransmitted too often", peer);
                }
            } else {
                drop("a different IKE_SA_INIT for a known initiator SPI", peer);
            }
            return;
        }

        final IkeMessage request = received.plain();
        final Optional<Payload> sa = request.first(PayloadType.SA);
        final Optional<Payload> ke = request.first(PayloadType.KE);
        final Optional<Payload> nonce = request.first(PayloadType.NONCE);
        if (sa.isEmpty() || ke.isEmpty() || nonce.isEmpty()) {
            drop("IKE_SA_INIT without SA, KE and Nonce payloads", peer);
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
        if (nonceI.length < MIN_NONCE_LENGTH || nonceI.length > MAX_NONCE_LENGTH) {
            drop("IKE_SA_INIT nonce of " + nonceI.length + " bytes", peer);
            return;
        }

        // Under load, or past this address's allowance: answer statelessly, before any
        // Diffie-Hellman. A real client retries with the cookie; a spoofed source never sees it.
        final InetAddress address = peer.getAddress();
        final boolean busy = registry_.halfOpenCount() >= settings_.cookieThreshold()
                || registry_.halfOpenCount(address, false) >= settings_.halfOpenPerAddress()
                || keyExchanges_.isBusy(scheduler_.now());
        final boolean cookieVerified = busy && hasValidCookie(request, nonceI, peer);
        if (busy && !cookieVerified) {
            stats_.cookiesSent_.increment();
            sendInitError(header, peer, natTraversal, NotifyPayload.of(NotifyType.COOKIE,
                    cookieFor(nonceI, peer, header.initiatorSpi())));
            return;
        }

        final ProposalSelector.Selection<IkeSuite> selection = ProposalSelector.selectIke(offered, kei.group(), false);
        if (!selection.isSelected()) {
            if (selection.invalidKeGroup() != 0) {
                LOG.debug("IKE_SA_INIT from {} used DH group {}; asking for {}", peer, kei.group(),
                        selection.invalidKeGroup());
                sendInitError(header, peer, natTraversal, NotifyPayload.of(NotifyType.INVALID_KE_PAYLOAD,
                        groupBytes(selection.invalidKeGroup())));
            } else {
                LOG.info("No acceptable IKE proposal from {}", peer);
                sendInitError(header, peer, natTraversal, NotifyPayload.of(NotifyType.NO_PROPOSAL_CHOSEN));
            }
            return;
        }
        if (cookieVerified && registry_.halfOpenCount(address, true) >= settings_.halfOpenPerAddress()) {
            // A host that answers cookies is still only one host: it may not take every slot.
            drop("too many half-open IKE SAs from " + address, peer);
            return;
        }

        final IkeSuite suite = selection.suite();
        // Before any Diffie-Hellman work: a value that could never work costs nothing, and the
        // work itself is rationed (see KeyExchangeLimiter). Refused the other way round, a flood
        // of invalid values cost a key pair each yet never counted as half-open, so it never
        // brought on COOKIEs.
        if (!KeyExchange.isValidPublicValue(suite.dhGroup(), kei.data())) {
            drop("invalid KE public value for DH group " + suite.dhGroup(), peer);
            return;
        }
        if (!keyExchanges_.tryAcquire(address, cookieVerified, scheduler_.now())) {
            drop("too many key exchanges from " + address, peer);
            return;
        }
        if (registry_.halfOpenCount() >= settings_.halfOpenLimit()) {
            // Every slot is taken. Refusing new clients would let a handful of hosts that answer
            // COOKIEs (5 slots each) hold all of them, renewing each every half-open-timeout, and
            // keep every device from connecting. A real client finishes IKE_AUTH within a round
            // trip or two, so evicting the longest waiting makes such a holder have to replace the
            // whole table faster than that, which the key exchange limits don't allow it. Only a
            // request that passed every check above, past the rationed key exchange, gets here.
            evictOldestHalfOpen(peer);
        }
        final KeyExchange keyExchange = KeyExchange.generate(suite.dhGroup());
        final byte[] sharedSecret = keyExchange.computeSharedSecret(kei.data());
        final byte[] nonceR = Bytes.random(NONCE_LENGTH);
        final long spiI = header.initiatorSpi();
        final long spiR = registry_.newResponderSpi();

        final List<Payload> payloads = Lists.newArrayList();
        payloads.add(Payload.of(PayloadType.SA, new SaPayload(ImmutableList.of(new SaPayload.Proposal(
                selection.proposal().number(), SaPayload.PROTOCOL_IKE, new byte[0], suite.transforms()))).encode()));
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
                delete(ikeSa);
            }
        }));

        LOG.debug("IKE_SA_INIT from {}: {}", peer, suite);
        transport_.sendIke(response, peer, natTraversal);
    }

    private static boolean hasNotify(
            final List<NotifyPayload> notifies,
            final int type) {
        return notifies.stream().anyMatch(n -> n.type() == type);
    }

    /**
     * Makes room for a new half-open IKE SA by deleting the one that has waited longest for
     * IKE_AUTH. Logged at most once a minute, with how many were evicted since.
     */
    private void evictOldestHalfOpen(
            final InetSocketAddress newcomer) {
        final Optional<IkeSa> oldest = registry_.oldestHalfOpen();
        if (oldest.isEmpty()) {
            return;
        }
        stats_.halfOpenEvicted_.increment();
        evictedSinceLogged_++;
        final long now = scheduler_.now();
        final boolean first = halfOpenFullLoggedAt_ == Long.MIN_VALUE;
        if (first || now - halfOpenFullLoggedAt_ >= HALF_OPEN_FULL_LOG_INTERVAL_MILLIS) {
            final String since = first ? "" : " in the last " + (now - halfOpenFullLoggedAt_) / MILLIS_PER_SECOND + "s";
            LOG.warn("All {} half-open IKE SA slots are taken: evicting the one waiting longest ({}) for {};"
                    + " {} evicted{}. Many may mean someone is holding the slots on purpose", settings_.halfOpenLimit(),
                    oldest.get().getInitPeer(), newcomer, evictedSinceLogged_, since);
            halfOpenFullLoggedAt_ = now;
            evictedSinceLogged_ = 0;
        }
        LOG.debug("Evicting half-open {} for {}", oldest.get(), newcomer);
        delete(oldest.get());
    }

    /**
     * {@code Cookie = VersionIDofSecret | prf(secret, Ni | IPi | SPIi)} (RFC 7296 2.6). The secret
     * rotates every few minutes; the previous one is still accepted.
     */
    private byte[] cookieFor(
            final byte[] nonceI,
            final InetSocketAddress peer,
            final long spiI) {
        rotateCookieSecret();
        return cookie(cookieVersion_, cookieSecret_, nonceI, peer, spiI);
    }

    private static byte[] cookie(
            final int version,
            final byte[] secret,
            final byte[] nonceI,
            final InetSocketAddress peer,
            final long spiI) {
        return Bytes.concat(new byte[] {(byte) version}, PrfAlgorithm.HMAC_SHA2_256.apply(secret, nonceI,
                peer.getAddress().getAddress(), Bytes.longToBytes(spiI)));
    }

    /**
     * Whether the request starts with a COOKIE notify we issued to this peer for this nonce and
     * initiator SPI (RFC 7296 2.6: it must be the first payload).
     */
    private boolean hasValidCookie(
            final IkeMessage request,
            final byte[] nonceI,
            final InetSocketAddress peer) {
        if (request.payloads().isEmpty() || request.payloads().get(0).type() != PayloadType.NOTIFY) {
            return false;
        }
        final NotifyPayload notify = NotifyPayload.parse(request.payloads().get(0).body());
        if (notify.type() != NotifyType.COOKIE || notify.data().length <= COOKIE_VERSION_LENGTH) {
            return false;
        }
        rotateCookieSecret();
        final int version = Byte.toUnsignedInt(notify.data()[0]);
        final byte[] secret;
        if (version == (cookieVersion_ & 0xFF)) {
            secret = cookieSecret_;
        } else if (version == ((cookieVersion_ - 1) & 0xFF)) {
            secret = previousCookieSecret_;
        } else {
            return false;
        }
        final byte[] expected = cookie(version, secret, nonceI, peer, request.header().initiatorSpi());
        return Bytes.constantTimeEquals(expected, notify.data());
    }

    private void rotateCookieSecret() {
        final long now = scheduler_.now();
        if (cookieSecretCreatedAt_ == Long.MIN_VALUE) {
            cookieSecretCreatedAt_ = now;
        } else if (now - cookieSecretCreatedAt_ >= COOKIE_SECRET_LIFETIME_MILLIS) {
            previousCookieSecret_ = cookieSecret_;
            cookieSecret_ = Bytes.random(32);
            cookieVersion_ = (cookieVersion_ + 1) & 0xFF;
            cookieSecretCreatedAt_ = now;
        }
    }

    /**
     * NAT detection payloads (RFC 7296 2.23). The source hash is deliberately wrong, so the
     * client always believes the responder is behind a NAT and uses UDP encapsulation.
     */
    private static List<Payload> natDetection(
            final long spiI,
            final long spiR,
            final InetSocketAddress peer) {
        return ImmutableList.of(
                notifyPayload(NotifyPayload.of(NotifyType.NAT_DETECTION_SOURCE_IP,
                        Bytes.random(NAT_DETECTION_HASH_LENGTH))),
                notifyPayload(NotifyPayload.of(NotifyType.NAT_DETECTION_DESTINATION_IP,
                        natHash(spiI, spiR, peer))));
    }

    private static byte[] natHash(
            final long spiI,
            final long spiR,
            final InetSocketAddress address) {
        try {
            final MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            sha1.update(Bytes.longToBytes(spiI));
            sha1.update(Bytes.longToBytes(spiR));
            sha1.update(address.getAddress().getAddress());
            sha1.update(new byte[] {(byte) (address.getPort() >>> 8), (byte) address.getPort()});
            return sha1.digest();
        } catch (final NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-1 is unavailable", e);
        }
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

    // Encrypted exchanges

    private void onEncryptedRequest(
            final IkeMessage.Received received,
            final InetSocketAddress peer,
            final boolean natTraversal) {
        final IkeHeader header = received.header();
        final Optional<IkeSa> found = registry_.findByResponderSpi(header.responderSpi());
        if (found.isEmpty() || found.get().getInitiatorSpi() != header.initiatorSpi()) {
            drop("unknown IKE SPI", peer);
            if (received.isEncrypted() && header.responderSpi() != 0L) {
                notifyInvalidIkeSpi(header, peer, natTraversal);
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
            if (sa.answerRetransmission()) {
                transport_.sendIke(sa.getLastResponse(), peer, natTraversal);
            } else {
                drop("message ID " + header.messageId() + " retransmitted too often", peer);
            }
            return;
        }
        if (header.messageId() != sa.getExpectedMessageId()) {
            drop("message ID " + header.messageId() + ", expected " + sa.getExpectedMessageId(), peer);
            return;
        }
        if (!received.isEncrypted()) {
            drop("unencrypted " + header.exchangeType() + " request", peer);
            return;
        }

        final IkeMessage request = received.decrypt(sa.getKeys().inbound());
        // Where the client was before this request, so a MOBIKE update can tell a real move from
        // the same address re-announced (which iOS does routinely).
        final InetSocketAddress previousPeer = sa.getPeer();
        sa.updatePeer(peer, natTraversal, scheduler_.now());

        final Response response = dispatch(sa, header, request, previousPeer);
        if (response == null) {
            drop("unexpected exchange " + header.exchangeType() + " in state " + sa.getState(), peer);
            return;
        }
        final IkeHeader responseHeader = responseHeader(sa.getInitiatorSpi(), sa.getResponderSpi(),
                ExchangeType.of(header.exchangeType()).orElseThrow(), header.messageId());
        final byte[] bytes = IkeMessage.encodeEncrypted(responseHeader, response.payloads(), sa.getKeys().outbound());
        sa.recordResponse(header.messageId(), received.bytes(), bytes);
        transport_.sendIke(bytes, sa.getPeer(), sa.isNatTraversal());
        if (response.afterSend() != null) {
            response.afterSend().run();
        }
    }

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
            case IKE_AUTH -> sa.getState() == IkeSa.State.INIT_DONE ? onIkeAuth(sa, request) : null;
            case CREATE_CHILD_SA -> sa.getState() == IkeSa.State.ESTABLISHED ? onCreateChildSa(sa, request) : null;
            case INFORMATIONAL -> sa.getState() == IkeSa.State.ESTABLISHED || sa.getState() == IkeSa.State.REKEYED
                    ? onInformational(sa, request, previousPeer) : null;
            default -> null;
        };
    }

    // IKE_AUTH

    /**
     * How IKE_AUTH authenticates: with which keys, checking which AUTH data, and whether a
     * post-quantum preshared key is mixed in.
     */
    private record PpkDecision(
            IkeKeys keys,
            byte[] authData,
            boolean used) {

    }

    /**
     * The payloads of an IKE_AUTH request, all parsed up front. Nothing in the handler may fail
     * once it starts changing state, or a malformed payload could leave an SA half updated with
     * its virtual IP leaked (the Java counterpart of the parsing crashes in Libreswan's
     * CVE-2023-23009 and CVE-2023-38710).
     */
    private record AuthRequest(
            IdPayload idi,
            AuthPayload auth,
            String requestedServerId,
            CpPayload cp,
            SaPayload sa,
            TsPayload tsi,
            TsPayload tsr,
            boolean initialContact,
            boolean mobike,
            boolean transportMode,
            byte[] ppkIdentity,
            byte[] noPpkAuth) {

        public static AuthRequest parse(
                final IkeMessage request) {
            final List<NotifyPayload> notifies = request.notifies();
            return new AuthRequest(
                    request.first(PayloadType.IDI).map(p -> IdPayload.parse(p.body())).orElse(null),
                    request.first(PayloadType.AUTH).map(p -> AuthPayload.parse(p.body())).orElse(null),
                    request.first(PayloadType.IDR).map(p -> IdPayload.parse(p.body()).identity()).orElse(null),
                    request.first(PayloadType.CP).map(p -> CpPayload.parse(p.body())).orElse(null),
                    request.first(PayloadType.SA).map(p -> SaPayload.parse(p.body())).orElse(null),
                    request.first(PayloadType.TSI).map(p -> TsPayload.parse(p.body())).orElse(null),
                    request.first(PayloadType.TSR).map(p -> TsPayload.parse(p.body())).orElse(null),
                    notifies.stream().anyMatch(n -> n.type() == NotifyType.INITIAL_CONTACT),
                    notifies.stream().anyMatch(n -> n.type() == NotifyType.MOBIKE_SUPPORTED),
                    notifies.stream().anyMatch(n -> n.type() == NotifyType.USE_TRANSPORT_MODE),
                    notifyData(notifies, NotifyType.PPK_IDENTITY),
                    notifyData(notifies, NotifyType.NO_PPK_AUTH));
        }

        private static byte[] notifyData(
                final List<NotifyPayload> notifies,
                final int type) {
            return notifies.stream().filter(n -> n.type() == type).findFirst().map(NotifyPayload::data).orElse(null);
        }

    }

    private Response onIkeAuth(
            final IkeSa sa,
            final IkeMessage request) {
        // Throws IkeParseException, before anything has changed, if any payload is malformed.
        final AuthRequest parsed = AuthRequest.parse(request);
        if (parsed.idi() == null || parsed.auth() == null) {
            // No AUTH means the client wants EAP, which Espresso does not offer.
            return authenticationFailed(sa, "<no AUTH payload: EAP is not supported>");
        }
        final String identity = parsed.idi().identity();
        final Optional<byte[]> psk = settings_.psks().apply(identity);

        // AUTH = prf(prf(Shared Secret, "Key Pad for IKEv2"), <InitiatorSignedOctets>), where the
        // signed octets are RealMessage1 | NonceRData | prf(SK_pi, RestOfInitIDPayload). Computed
        // even for an unknown identity, so a rejection takes as long either way.
        // The PPK decision only chooses keys and AUTH data: a refusal (empty) is acted on after the
        // AUTH computation, so it takes no less time than a wrong key and says nothing about which
        // identities have a required PPK.
        final IkeSuite suite = sa.getSuite();
        final Optional<PpkDecision> ppk = decidePpk(sa, parsed, identity);
        final IkeKeys keys = ppk.map(PpkDecision::keys).orElse(sa.getKeys());
        final byte[] authData = ppk.map(PpkDecision::authData).orElse(parsed.auth().data());
        final byte[] padKey = suite.prf().apply(psk.orElse(UNKNOWN_CLIENT_KEY), KEY_PAD);
        final byte[] macedIdI = suite.prf().apply(keys.skPi(), parsed.idi().encode());
        final boolean verified = suite.prf().verify(authData, padKey, sa.getInitRequest(), sa.getNonceR(), macedIdI);
        if (ppk.isEmpty() || psk.isEmpty() || parsed.auth().method() != AuthPayload.SHARED_KEY || !verified) {
            return authenticationFailed(sa, identity);
        }
        if (settings_.disabled().test(identity)) {
            // Checked only once the keys are right, so only the device itself learns it is disabled.
            // DEBUG, and nothing in its activity: on-demand retries for as long as it's disabled,
            // and disabling it was logged.
            LOG.debug("{} is disabled: refused from {}", Logs.safe(identity), sa.getPeer());
            return new Response(ImmutableList.of(notifyPayload(NotifyPayload.of(NotifyType.AUTHENTICATION_FAILED))),
                    () -> delete(sa));
        }

        final IdPayload idr = IdPayload.forIdentity(settings_.serverIdentity());
        if (parsed.requestedServerId() != null && !parsed.requestedServerId().equals(settings_.serverIdentity())) {
            LOG.warn(MISMATCHED_SERVER_ID, Logs.safe(identity), Logs.safe(parsed.requestedServerId()),
                    settings_.serverIdentity());
        }
        final byte[] macedIdR = suite.prf().apply(keys.skPr(), idr.encode());
        final byte[] ourAuth = suite.prf().apply(padKey, sa.getInitResponse(), sa.getNonceI(), macedIdR);

        // Authenticated: from here on nothing parses, so nothing can fail half way.
        sa.setKeys(keys);
        sa.setPpk(ppk.get().used());
        sa.cancelHalfOpenTimer();
        registry_.promote(sa);
        sa.setIdentity(identity);
        sa.setState(IkeSa.State.ESTABLISHED);
        sa.forgetInitMessages();
        stats_.established_.increment();

        if (parsed.initialContact()) {
            // The client has no other SAs with us: anything left over from its previous
            // connection is stale.
            for (final IkeSa stale : registry_.findActive(identity)) {
                if (stale != sa) {
                    LOG.info("Removing stale {} after INITIAL_CONTACT", stale);
                    close(stale, Closed.REPLACED);
                }
            }
        }
        enforceSaLimit(sa, identity);

        final List<Payload> payloads = Lists.newArrayList();
        payloads.add(Payload.of(PayloadType.IDR, idr.encode()));
        payloads.add(Payload.of(PayloadType.AUTH, new AuthPayload(AuthPayload.SHARED_KEY, ourAuth).encode()));
        if (ppk.get().used()) {
            // RFC 8784 3: an empty PPK_IDENTITY tells the client the PPK was used.
            payloads.add(notifyPayload(NotifyPayload.of(NotifyType.PPK_IDENTITY)));
        }
        payloads.addAll(createFirstChild(sa, parsed, identity));
        if (settings_.mobike() && parsed.mobike()) {
            sa.setMobike(true);
            payloads.add(notifyPayload(NotifyPayload.of(NotifyType.MOBIKE_SUPPORTED)));
        }

        LOG.info("{} connected from {} with virtual IP {}{}", Logs.safe(identity), sa.getPeer(),
                sa.getVirtualIp() != 0 ? Ipv4.format(sa.getVirtualIp()) : "-",
                sa.isPpk() ? ", post-quantum PPK" : "");
        scheduleIdleCheck(sa);
        listener_.connected(sa);
        return Response.of(payloads);
    }

    /**
     * Decides how IKE_AUTH authenticates (RFC 8784 3, Table 1): with which keys and which AUTH
     * data, or, if empty, not at all.
     * <ul>
     *   <li>Both sent USE_PPK and the client names its PPK: mix it in, check AUTH. A wrong PPK
     *   then fails AUTH, required or not.</li>
     *   <li>Both sent USE_PPK but the client names a PPK it doesn't have here: if its PPK isn't
     *   required and it sent NO_PPK_AUTH, check that (computed without a PPK) instead; otherwise
     *   refuse. No PPK_IDENTITY at all: refuse.</li>
     *   <li>No USE_PPK: the usual keys, unless this client is required to use its PPK.</li>
     * </ul>
     */
    private Optional<PpkDecision> decidePpk(
            final IkeSa sa,
            final AuthRequest parsed,
            final String identity) {
        final Optional<Ppk> ppk = settings_.ppks().apply(identity);
        final boolean required = ppk.isPresent() && ppk.get().required();
        if (!sa.isPpkOffered()) {
            return required ? Optional.empty()
                    : Optional.of(new PpkDecision(sa.getKeys(), parsed.auth().data(), false));
        }
        if (parsed.ppkIdentity() == null) {
            return Optional.empty();
        }
        if (ppk.isPresent() && namesPpk(parsed.ppkIdentity(), identity)) {
            return Optional.of(new PpkDecision(sa.getKeys().withPpk(sa.getSuite().prf(), ppk.get().key()),
                    parsed.auth().data(), true));
        }
        if (!required && parsed.noPpkAuth() != null) {
            return Optional.of(new PpkDecision(sa.getKeys(), parsed.noPpkAuth(), false));
        }
        return Optional.empty();
    }

    /**
     * Whether a PPK_IDENTITY names this client's PPK, whose identifier is the client's identity:
     * PPK_ID_OPAQUE (1) or PPK_ID_FIXED (2) followed by it, or (leniently) the identity alone.
     * A wrong PPK fails AUTH regardless, so leniency here costs nothing.
     */
    /* package */ static boolean namesPpk(
            final byte[] ppkIdentity,
            final String identity) {
        final byte[] id = identity.getBytes(StandardCharsets.UTF_8);
        if (ppkIdentity.length == id.length + 1 && (ppkIdentity[0] == PPK_ID_OPAQUE || ppkIdentity[0] == PPK_ID_FIXED)
                && Arrays.equals(ppkIdentity, 1, ppkIdentity.length, id, 0, id.length)) {
            return true;
        }
        return Arrays.equals(ppkIdentity, id);
    }

    /**
     * Keeps one client from holding more than {@link #MAX_IKE_SAS_PER_CLIENT} IKE SAs (each with
     * its own virtual IP) by removing its oldest.
     */
    private void enforceSaLimit(
            final IkeSa sa,
            final String identity) {
        final List<IkeSa> others = registry_.findActive(identity).stream()
                .filter(other -> other != sa)
                .collect(ImmutableList.toImmutableList());
        for (int i = 0; i <= others.size() - MAX_IKE_SAS_PER_CLIENT; i++) {
            LOG.info("{} has too many IKE SAs; removing its oldest, {}", Logs.safe(identity), others.get(i));
            close(others.get(i), Closed.REPLACED);
        }
    }

    private Response authenticationFailed(
            final IkeSa sa,
            final String identity) {
        stats_.authFailures_.increment();
        LOG.warn("Authentication failed for '{}' from {}", Logs.safe(identity), sa.getPeer());
        listener_.authenticationFailed(identity, sa.getPeer());
        return new Response(ImmutableList.of(notifyPayload(NotifyPayload.of(NotifyType.AUTHENTICATION_FAILED))),
                () -> delete(sa));
    }

    /**
     * The CP, SA, TSi and TSr payloads that set up the first Child SA, or an error notify if it
     * cannot be created (the IKE SA stays up either way, RFC 7296 1.2). Works only on the
     * already parsed request, so it cannot fail part way.
     */
    private List<Payload> createFirstChild(
            final IkeSa sa,
            final AuthRequest parsed,
            final String identity) {
        if (parsed.cp() == null || parsed.cp().cfgType() != CpPayload.CFG_REQUEST) {
            return ImmutableList.of(notifyPayload(NotifyPayload.of(NotifyType.FAILED_CP_REQUIRED)));
        }
        if (parsed.transportMode() || parsed.sa() == null || parsed.tsi() == null || parsed.tsr() == null) {
            return ImmutableList.of(notifyPayload(NotifyPayload.of(NotifyType.NO_PROPOSAL_CHOSEN)));
        }
        final ProposalSelector.Selection<ChildSuite> selection = ProposalSelector.selectEsp(
                parsed.sa(), ProposalSelector.DhMode.IGNORE, 0);
        if (!selection.isSelected()) {
            LOG.info("No acceptable ESP proposal from {}", Logs.safe(identity));
            return ImmutableList.of(notifyPayload(NotifyPayload.of(NotifyType.NO_PROPOSAL_CHOSEN)));
        }

        final OptionalInt allocated = pool_.allocate(identity);
        if (allocated.isEmpty()) {
            LOG.warn("Address pool {} is exhausted", pool_.getCidr());
            return ImmutableList.of(notifyPayload(NotifyPayload.of(NotifyType.INTERNAL_ADDRESS_FAILURE)));
        }
        final int virtualIp = allocated.getAsInt();
        final Optional<TsPayload> tsi = narrowInitiator(parsed.tsi(), virtualIp);
        final Optional<TsPayload> tsr = narrowResponder(parsed.tsr(), settings_.routes());
        if (tsi.isEmpty() || tsr.isEmpty()) {
            pool_.release(virtualIp);
            return ImmutableList.of(notifyPayload(NotifyPayload.of(NotifyType.TS_UNACCEPTABLE)));
        }

        final ChildSuite suite = selection.suite();
        final int outboundSpi = ByteBuffer.wrap(selection.proposal().spi()).getInt();
        final ChildSa child = newChild(sa, suite, outboundSpi, null, sa.getNonceI(), sa.getNonceR(),
                tsi.get(), tsr.get());
        sa.setVirtualIp(virtualIp);
        registry_.bindVirtualIp(virtualIp, sa);

        final CpPayload reply = new CpPayload(CpPayload.CFG_REPLY, ImmutableList.of(
                new CpPayload.Attribute(CpPayload.INTERNAL_IP4_ADDRESS, Ipv4.toBytes(virtualIp)),
                new CpPayload.Attribute(CpPayload.INTERNAL_IP4_DNS, Ipv4.toBytes(settings_.dnsServer()))));
        return ImmutableList.of(
                Payload.of(PayloadType.CP, reply.encode()),
                Payload.of(PayloadType.SA, childSaPayload(selection.proposal().number(), child)),
                Payload.of(PayloadType.TSI, tsi.get().encode()),
                Payload.of(PayloadType.TSR, tsr.get().encode()));
    }

    private ChildSa newChild(
            final IkeSa sa,
            final ChildSuite suite,
            final int outboundSpi,
            final byte[] sharedSecret,
            final byte[] nonceI,
            final byte[] nonceR,
            final TsPayload tsi,
            final TsPayload tsr) {
        final var ciphers = ChildSa.deriveCiphers(sa.getSuite().prf(), sa.getKeys().skD(), suite, sharedSecret,
                nonceI, nonceR);
        final ChildSa child = new ChildSa(sa, registry_.newInboundSpi(), outboundSpi, suite, ciphers[0],
                ciphers[1], tsi, tsr, scheduler_.now());
        sa.getChildren().add(child);
        registry_.addChild(child);
        LOG.debug("Child SA {}/{} for {}: {}", String.format("%08x", child.getInboundSpi()),
                String.format("%08x", outboundSpi), sa.getIdentity(), suite);
        return child;
    }

    private static byte[] childSaPayload(
            final int proposalNumber,
            final ChildSa child) {
        return new SaPayload(ImmutableList.of(new SaPayload.Proposal(proposalNumber, SaPayload.PROTOCOL_ESP,
                Bytes.intToBytes(child.getInboundSpi()), child.getSuite().transforms()))).encode();
    }

    /**
     * TSi becomes the client's virtual address alone, keeping the protocol and ports of the
     * IPv4 selector that covers it.
     */
    private static Optional<TsPayload> narrowInitiator(
            final TsPayload tsi,
            final int virtualIp) {
        return tsi.selectors().stream()
                .filter(ts -> ts.containsIpv4(virtualIp))
                .findFirst()
                .map(ts -> new TrafficSelector(TsPayload.TS_IPV4_ADDR_RANGE, ts.ipProtocol(), ts.startPort(),
                        ts.endPort(), Ipv4.toBytes(virtualIp), Ipv4.toBytes(virtualIp)))
                .map(ts -> new TsPayload(ImmutableList.of(ts)));
    }

    /**
     * TSr becomes the overlap of the client's IPv4 selectors (normally {@code 0.0.0.0/0}) with
     * the configured routes, one selector per overlapping pair, keeping the client's protocol and
     * ports; IPv6 is dropped. iOS and macOS route exactly these through the tunnel, which is how
     * a split tunnel works (RFC 7296 2.9). Empty if nothing overlaps.
     */
    /* package */ static Optional<TsPayload> narrowResponder(
            final TsPayload tsr,
            final List<Cidr> routes) {
        final List<TrafficSelector> narrowed = Lists.newArrayList();
        final List<TrafficSelector> ipv4 = tsr.selectors().stream()
                .filter(TrafficSelector::isIpv4)
                .collect(ImmutableList.toImmutableList());
        for (final TrafficSelector offered : ipv4) {
            for (final Cidr route : routes) {
                final int start = maxUnsigned(offered.startIpv4(), route.network());
                final int end = minUnsigned(offered.endIpv4(), route.last());
                if (Integer.compareUnsigned(start, end) <= 0 && narrowed.size() < MAX_TRAFFIC_SELECTORS) {
                    narrowed.add(new TrafficSelector(TsPayload.TS_IPV4_ADDR_RANGE, offered.ipProtocol(),
                            offered.startPort(), offered.endPort(), Ipv4.toBytes(start), Ipv4.toBytes(end)));
                }
            }
        }
        return narrowed.isEmpty() ? Optional.empty() : Optional.of(new TsPayload(ImmutableList.copyOf(narrowed)));
    }

    private static int maxUnsigned(
            final int a,
            final int b) {
        return Integer.compareUnsigned(a, b) >= 0 ? a : b;
    }

    private static int minUnsigned(
            final int a,
            final int b) {
        return Integer.compareUnsigned(a, b) <= 0 ? a : b;
    }

    // CREATE_CHILD_SA

    private Response onCreateChildSa(
            final IkeSa sa,
            final IkeMessage request) {
        final Optional<Payload> saPayload = request.first(PayloadType.SA);
        final Optional<Payload> nonce = request.first(PayloadType.NONCE);
        if (saPayload.isEmpty() || nonce.isEmpty()) {
            return Response.error(NotifyType.INVALID_SYNTAX);
        }
        final byte[] nonceI = nonce.get().body();
        if (nonceI.length < MIN_NONCE_LENGTH || nonceI.length > MAX_NONCE_LENGTH) {
            return Response.error(NotifyType.INVALID_SYNTAX);
        }
        final SaPayload offered = SaPayload.parse(saPayload.get().body());
        final Optional<KePayload> ke = request.first(PayloadType.KE).map(p -> KePayload.parse(p.body()));
        if (!rekeys_.tryAcquire(sa.getIdentity(), scheduler_.now())) {
            // Before any key exchange. The client may try again later (RFC 7296 2.25); its SAs
            // are untouched. One refused for minutes should close its IKE SA (2.25 again) and
            // connect anew, which IKE_SA_INIT's limits ration and which lands in the same bucket.
            stats_.rekeysRefused_.increment();
            LOG.debug("{} is rekeying too often; refused", Logs.safe(sa.getIdentity()));
            return Response.error(NotifyType.TEMPORARY_FAILURE);
        }

        final boolean ikeRekey = offered.proposals().stream()
                .anyMatch(p -> p.protocolId() == SaPayload.PROTOCOL_IKE);
        return ikeRekey
                ? rekeyIkeSa(sa, offered, nonceI, ke)
                : rekeyChildSa(sa, request, offered, nonceI, ke);
    }

    private Response rekeyIkeSa(
            final IkeSa sa,
            final SaPayload offered,
            final byte[] nonceI,
            final Optional<KePayload> ke) {
        if (ke.isEmpty()) {
            return Response.error(NotifyType.INVALID_SYNTAX);
        }
        final ProposalSelector.Selection<IkeSuite> selection = ProposalSelector.selectIke(offered, ke.get().group(),
                true);
        if (!selection.isSelected()) {
            return selection.invalidKeGroup() != 0
                    ? Response.of(ImmutableList.of(notifyPayload(NotifyPayload.of(NotifyType.INVALID_KE_PAYLOAD,
                            groupBytes(selection.invalidKeGroup())))))
                    : Response.error(NotifyType.NO_PROPOSAL_CHOSEN);
        }

        final IkeSuite suite = selection.suite();
        final KeyExchange keyExchange = KeyExchange.generate(suite.dhGroup());
        final byte[] sharedSecret = keyExchange.computeSharedSecret(ke.get().data());
        final byte[] nonceR = Bytes.random(NONCE_LENGTH);
        final long spiI = ByteBuffer.wrap(selection.proposal().spi()).getLong();
        final long spiR = registry_.newResponderSpi();
        final IkeKeys keys = IkeKeys.deriveRekey(sa.getSuite().prf(), sa.getKeys().skD(), suite, sharedSecret,
                nonceI, nonceR, spiI, spiR);

        final IkeSa replacement = new IkeSa(spiI, spiR, suite, keys, nonceI, nonceR, new byte[0], new byte[0],
                sa.getPeer(), sa.isNatTraversal(), IkeSa.State.ESTABLISHED, scheduler_.now());
        replacement.setIdentity(sa.getIdentity());
        replacement.setVirtualIp(sa.getVirtualIp());
        replacement.setMobike(sa.isMobike());
        replacement.setPpk(sa.isPpk());
        for (final ChildSa child : sa.getChildren()) {
            child.setOwner(replacement);
            replacement.getChildren().add(child);
        }
        sa.getChildren().clear();
        sa.setState(IkeSa.State.REKEYED);
        registry_.addEstablished(replacement);
        if (replacement.getVirtualIp() != 0) {
            registry_.bindVirtualIp(replacement.getVirtualIp(), replacement);
        }
        // Each rekeyed SA lingers for a minute: without this, a client rekeying in a loop could
        // pile up as many as it liked, each costing a Diffie-Hellman.
        enforceSaLimit(replacement, replacement.getIdentity());
        stats_.rekeys_.increment();
        scheduleIdleCheck(replacement);
        sa.setLingerTimer(scheduler_.schedule(REKEYED_LINGER_MILLIS, () -> {
            if (sa.getState() == IkeSa.State.REKEYED) {
                delete(sa);
            }
        }));
        LOG.info("Rekeyed {} as {}", sa, replacement);

        final SaPayload.Proposal accepted = new SaPayload.Proposal(selection.proposal().number(),
                SaPayload.PROTOCOL_IKE, Bytes.longToBytes(spiR), suite.transforms());
        return Response.of(ImmutableList.of(
                Payload.of(PayloadType.SA, new SaPayload(ImmutableList.of(accepted)).encode()),
                Payload.of(PayloadType.NONCE, nonceR),
                Payload.of(PayloadType.KE, new KePayload(suite.dhGroup(), keyExchange.getPublicValue()).encode())));
    }

    private Response rekeyChildSa(
            final IkeSa sa,
            final IkeMessage request,
            final SaPayload offered,
            final byte[] nonceI,
            final Optional<KePayload> ke) {
        final Optional<NotifyPayload> rekey = request.findNotify(NotifyType.REKEY_SA);
        if (rekey.isEmpty()) {
            // Espresso runs one tunnel per client; extra Child SAs are refused.
            return Response.error(NotifyType.NO_ADDITIONAL_SAS);
        }
        if (rekey.get().spi().length != ESP_SPI_LENGTH) {
            return Response.error(NotifyType.INVALID_SYNTAX);
        }
        // The notify carries the SPI the client receives on, which is our outbound SPI.
        final int oldOutboundSpi = ByteBuffer.wrap(rekey.get().spi()).getInt();
        // A Child SA already replaced by a rekey is not rekeyed again (RFC 7296 2.25): its
        // replacement is.
        final Optional<ChildSa> old = sa.getChildren().stream()
                .filter(c -> c.getOutboundSpi() == oldOutboundSpi && !c.isRetired())
                .findFirst();
        if (old.isEmpty()) {
            return Response.of(ImmutableList.of(notifyPayload(new NotifyPayload(SaPayload.PROTOCOL_ESP,
                    rekey.get().spi(), NotifyType.CHILD_SA_NOT_FOUND, new byte[0]))));
        }

        if (sa.getChildren().size() >= MAX_CHILD_SAS_PER_IKE_SA) {
            // Retired SAs are removed within a minute; the client can try again then.
            return Response.error(NotifyType.TEMPORARY_FAILURE);
        }

        final ProposalSelector.DhMode dhMode = ke.isPresent()
                ? ProposalSelector.DhMode.REQUIRED : ProposalSelector.DhMode.NONE;
        final ProposalSelector.Selection<ChildSuite> selection = ProposalSelector.selectEsp(offered, dhMode,
                ke.map(KePayload::group).orElse(0));
        if (!selection.isSelected()) {
            return selection.invalidKeGroup() != 0
                    ? Response.of(ImmutableList.of(notifyPayload(NotifyPayload.of(NotifyType.INVALID_KE_PAYLOAD,
                            groupBytes(selection.invalidKeGroup())))))
                    : Response.error(NotifyType.NO_PROPOSAL_CHOSEN);
        }

        final ChildSuite suite = selection.suite();
        KeyExchange keyExchange = null;
        byte[] sharedSecret = null;
        if (ke.isPresent()) {
            keyExchange = KeyExchange.generate(suite.dhGroup());
            sharedSecret = keyExchange.computeSharedSecret(ke.get().data());
        }
        final byte[] nonceR = Bytes.random(NONCE_LENGTH);
        final ChildSa replacement = newChild(sa, suite, ByteBuffer.wrap(selection.proposal().spi()).getInt(),
                sharedSecret, nonceI, nonceR, old.get().getTsi(), old.get().getTsr());
        old.get().retire();
        stats_.rekeys_.increment();
        // Cancelled if the IKE SA is deleted first (IkeSa.cancelTimers), so it holds nothing.
        old.get().setLingerTimer(scheduler_.schedule(REKEYED_LINGER_MILLIS, () -> removeChild(sa, old.get())));

        final List<Payload> payloads = Lists.newArrayList();
        payloads.add(Payload.of(PayloadType.SA, childSaPayload(selection.proposal().number(), replacement)));
        payloads.add(Payload.of(PayloadType.NONCE, nonceR));
        if (keyExchange != null) {
            payloads.add(Payload.of(PayloadType.KE, new KePayload(suite.dhGroup(),
                    keyExchange.getPublicValue()).encode()));
        }
        payloads.add(Payload.of(PayloadType.TSI, replacement.getTsi().encode()));
        payloads.add(Payload.of(PayloadType.TSR, replacement.getTsr().encode()));
        return Response.of(payloads);
    }

    // INFORMATIONAL

    private Response onInformational(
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
                afterSend = () -> close(sa, Closed.DISCONNECTED);
            } else if (delete.protocolId() == SaPayload.PROTOCOL_ESP) {
                final List<Integer> ours = Lists.newArrayList();
                for (final int spi : delete.spis()) {
                    sa.getChildren().stream()
                            .filter(c -> c.getOutboundSpi() == spi)
                            .findFirst()
                            .ifPresent(child -> {
                                ours.add(child.getInboundSpi());
                                removeChild(sa, child);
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
                listener_.moved(sa, previousPeer);
            }
            payloads.addAll(natDetection(sa.getInitiatorSpi(), sa.getResponderSpi(), sa.getPeer()));
        }
        cookie2.ifPresent(cookie -> payloads.add(notifyPayload(cookie)));

        return new Response(payloads, afterSend);
    }

    // SAs Espresso doesn't know

    /**
     * Answers an encrypted request on an IKE SA Espresso doesn't know, typically one from before
     * a restart: an unprotected response with the request's SPIs and message ID and an
     * INVALID_IKE_SPI notification (RFC 7296 2.21.4), so the client can tell the SA is gone and
     * connect again rather than wait for its liveness checks to time out. Unprotected, it is only
     * a hint that a client may ignore; rate limited, since anyone can solicit one.
     */
    private void notifyInvalidIkeSpi(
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
        stats_.unknownSpiNotifies_.increment();
    }

    /**
     * Answers an ESP packet for a Child SA Espresso doesn't know, from an address with no IKE SA
     * at all (a client connected from before a restart), with an unprotected INFORMATIONAL
     * carrying INVALID_SPI and that SPI (RFC 7296 1.5): a hint the client may use to connect
     * again. Not sent to an address that has an IKE SA, whose late packets for a Child SA just
     * rekeyed away are expected; nor for an ESP packet shorter than the hint itself.
     *
     * @param length the UDP payload's length
     */
    public void onUnknownEsp(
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
        final NotifyPayload invalidSpi = new NotifyPayload(SaPayload.PROTOCOL_ESP, Bytes.intToBytes(spi),
                NotifyType.INVALID_SPI, new byte[0]);
        transport_.sendIke(IkeMessage.encode(header, ImmutableList.of(notifyPayload(invalidSpi))), peer, true);
        stats_.unknownSpiNotifies_.increment();
    }

    // Lifecycle

    private void removeChild(
            final IkeSa sa,
            final ChildSa child) {
        if (sa.getChildren().remove(child)) {
            registry_.removeChild(child);
        } else if (child.getOwner() != sa && child.getOwner().getChildren().remove(child)) {
            // Moved to a replacement IKE SA by a rekey since this was scheduled.
            registry_.removeChild(child);
        }
    }

    /**
     * Deletes an IKE SA and its Child SAs, releasing its virtual IP unless a rekeyed replacement
     * now owns it.
     */
    public void delete(
            final IkeSa sa) {
        if (sa.getState() == IkeSa.State.DELETED) {
            return;
        }
        // Nothing scheduled may keep a deleted SA (and what it holds) in memory.
        sa.cancelTimers();
        sa.setState(IkeSa.State.DELETED);
        if (registry_.remove(sa)) {
            pool_.release(sa.getVirtualIp());
            clientGone_.accept(sa.getVirtualIp());
        }
    }

    /**
     * Deletes every IKE SA of {@code identity}, with their Child SAs, virtual IPs and flows, as
     * {@link Closed#DISABLED}. Espresso never initiates exchanges, so the client isn't told: it
     * finds out from its liveness checks, or sooner from the unprotected INVALID_IKE_SPI and
     * INVALID_SPI hints its next packets get. On the event loop.
     *
     * @return how many IKE SAs were deleted
     */
    public int disconnect(
            final String identity) {
        final List<IkeSa> sas = registry_.findActive(identity);
        for (final IkeSa sa : sas) {
            close(sa, Closed.DISABLED);
        }
        return sas.size();
    }

    /**
     * Deletes an established IKE SA the client will notice is gone, and tells the listener.
     */
    private void close(
            final IkeSa sa,
            final Closed reason) {
        final boolean established = sa.getState() == IkeSa.State.ESTABLISHED;
        delete(sa);
        if (established) {
            listener_.closed(sa, reason);
        }
    }

    private void scheduleIdleCheck(
            final IkeSa sa) {
        final long timeout = settings_.idleTimeoutMillis();
        sa.setIdleTimer(scheduler_.schedule(timeout, new Runnable() {
            @Override
            public void run() {
                if (sa.getState() != IkeSa.State.ESTABLISHED) {
                    return;
                }
                final long idle = scheduler_.now() - sa.getLastSeen();
                if (idle >= timeout) {
                    LOG.info("{} idle for {}s; removing", sa, idle / 1000L);
                    close(sa, Closed.TIMED_OUT);
                } else {
                    sa.setIdleTimer(scheduler_.schedule(timeout - idle, this));
                }
            }
        }));
    }

    // Helpers

    private static IkeHeader responseHeader(
            final long spiI,
            final long spiR,
            final ExchangeType exchange,
            final long messageId) {
        return new IkeHeader(spiI, spiR, 0, IkeHeader.IKE_MAJOR_VERSION, 0, exchange.getValue(),
                IkeHeader.FLAG_RESPONSE, messageId, 0L);
    }

    private static Payload notifyPayload(
            final NotifyPayload notify) {
        return Payload.of(PayloadType.NOTIFY, notify.encode());
    }

    private static byte[] groupBytes(
            final int group) {
        return new byte[] {(byte) (group >>> 8), (byte) group};
    }

    /**
     * The type of the first payload we do not understand that has its critical bit set.
     */
    private static OptionalInt unsupportedCritical(
            final IkeMessage message) {
        return message.payloads().stream()
                .filter(p -> p.critical() && !PayloadType.isKnown(p.type()))
                .mapToInt(Payload::type)
                .findFirst();
    }

    private void drop(
            final String reason,
            final InetSocketAddress peer) {
        stats_.dropped_.increment();
        LOG.debug("Dropped IKE message from {}: {}", peer, reason);
    }

}
