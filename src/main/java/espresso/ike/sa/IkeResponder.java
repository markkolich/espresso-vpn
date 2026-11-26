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

package espresso.ike.sa;

import com.google.common.collect.ImmutableList;
import com.google.common.collect.Lists;
import espresso.crypto.Bytes;
import espresso.crypto.CryptoException;
import espresso.crypto.KeyExchange;
import espresso.ike.ExchangeType;
import espresso.ike.IkeHeader;
import espresso.ike.IkeMessage;
import espresso.ike.IkeParseException;
import espresso.ike.NotifyType;
import espresso.ike.Payload;
import espresso.ike.PayloadType;
import espresso.ike.payload.AuthPayload;
import espresso.ike.payload.CpPayload;
import espresso.ike.payload.DeletePayload;
import espresso.ike.payload.IdPayload;
import espresso.ike.payload.KePayload;
import espresso.ike.payload.NotifyPayload;
import espresso.ike.payload.SaPayload;
import espresso.ike.payload.TsPayload;
import espresso.ike.payload.TsPayload.TrafficSelector;
import espresso.loop.Scheduler;
import espresso.net.AddressPool;
import espresso.net.Ipv4;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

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
 *   everything ({@code 0.0.0.0/0}) on the other, a full tunnel.</li>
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
    private static final int NAT_DETECTION_HASH_LENGTH = 20;
    private static final int ESP_SPI_LENGTH = 4;
    private static final int IKE_SPI_LENGTH = 8;

    /**
     * How long a rekeyed SA lingers if the client never deletes it.
     */
    private static final long REKEYED_LINGER_MILLIS = 60_000L;

    private final Settings settings_;
    private final SaRegistry registry_;
    private final AddressPool pool_;
    private final Transport transport_;
    private final Scheduler scheduler_;
    private final IntConsumer clientGone_;
    private final Stats stats_ = new Stats();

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
     * Responder settings.
     *
     * @param serverIdentity our IDr, which must equal the profile's RemoteIdentifier
     * @param psks the pre-shared key for a client identity (IDi), if the client is known
     * @param mobike whether to agree to MOBIKE (RFC 4555)
     * @param halfOpenLimit the most IKE SAs allowed to wait for IKE_AUTH at once
     * @param halfOpenTimeoutMillis how long an IKE SA may wait for IKE_AUTH
     * @param idleTimeoutMillis how long an established IKE SA may go without hearing from the
     *     client (IKE or ESP) before it is deleted
     * @param dnsServer the DNS server handed out in the CP payload
     */
    public record Settings(
            String serverIdentity,
            Function<String, Optional<byte[]>> psks,
            boolean mobike,
            int halfOpenLimit,
            long halfOpenTimeoutMillis,
            long idleTimeoutMillis,
            int dnsServer) {

    }

    /**
     * Counters, read by the status API from any thread.
     */
    public static final class Stats {

        private final LongAdder established_ = new LongAdder();
        private final LongAdder authFailures_ = new LongAdder();
        private final LongAdder dropped_ = new LongAdder();
        private final LongAdder rekeys_ = new LongAdder();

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
            final IntConsumer clientGone) {
        settings_ = settings;
        registry_ = registry;
        pool_ = pool;
        transport_ = transport;
        scheduler_ = scheduler;
        clientGone_ = clientGone;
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
        }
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
                // A retransmission: answer exactly as before.
                transport_.sendIke(existing.get().getLastResponse(), peer, natTraversal);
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

        final KePayload kei = KePayload.parse(ke.get().body());
        final ProposalSelector.Selection<IkeSuite> selection =
                ProposalSelector.selectIke(SaPayload.parse(sa.get().body()), kei.group(), false);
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
        if (registry_.halfOpenCount() >= settings_.halfOpenLimit()) {
            drop("too many half-open IKE SAs", peer);
            return;
        }

        final IkeSuite suite = selection.suite();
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
        if (request.findNotify(NotifyType.NAT_DETECTION_DESTINATION_IP).isPresent()) {
            payloads.addAll(natDetection(spiI, spiR, peer));
        }

        final byte[] response = IkeMessage.encode(responseHeader(spiI, spiR, ExchangeType.IKE_SA_INIT, 0L), payloads);
        final IkeKeys keys = IkeKeys.derive(suite, sharedSecret, nonceI, nonceR, spiI, spiR);
        final IkeSa ikeSa = new IkeSa(spiI, spiR, suite, keys,
                nonceI, nonceR, received.bytes(), response, peer, natTraversal, IkeSa.State.INIT_DONE,
                scheduler_.now());
        ikeSa.recordResponse(0L, response);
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
            return;
        }
        final IkeSa sa = found.get();
        if (header.messageId() == sa.getLastResponseMessageId() && sa.getLastResponse() != null) {
            // A retransmitted request. Only answer one that authenticates, so a forged copy
            // cannot make us send.
            received.decrypt(sa.getKeys().inbound());
            transport_.sendIke(sa.getLastResponse(), peer, natTraversal);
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
        sa.updatePeer(peer, natTraversal, scheduler_.now());

        final Response response = dispatch(sa, header, request);
        if (response == null) {
            drop("unexpected exchange " + header.exchangeType() + " in state " + sa.getState(), peer);
            return;
        }
        final IkeHeader responseHeader = responseHeader(sa.getInitiatorSpi(), sa.getResponderSpi(),
                ExchangeType.of(header.exchangeType()).orElseThrow(), header.messageId());
        final byte[] bytes = IkeMessage.encodeEncrypted(responseHeader, response.payloads(), sa.getKeys().outbound());
        sa.recordResponse(header.messageId(), bytes);
        transport_.sendIke(bytes, sa.getPeer(), sa.isNatTraversal());
        if (response.afterSend() != null) {
            response.afterSend().run();
        }
    }

    private Response dispatch(
            final IkeSa sa,
            final IkeHeader header,
            final IkeMessage request) {
        final OptionalInt critical = unsupportedCritical(request);
        if (critical.isPresent()) {
            return Response.of(ImmutableList.of(notifyPayload(NotifyPayload.of(NotifyType.UNSUPPORTED_CRITICAL_PAYLOAD,
                    new byte[] {(byte) critical.getAsInt()}))));
        }
        final Optional<ExchangeType> exchange = header.getExchangeType();
        if (exchange.isEmpty()) {
            return null;
        }
        return switch (exchange.get()) {
            case IKE_AUTH -> sa.getState() == IkeSa.State.INIT_DONE ? onIkeAuth(sa, request) : null;
            case CREATE_CHILD_SA -> sa.getState() == IkeSa.State.ESTABLISHED ? onCreateChildSa(sa, request) : null;
            case INFORMATIONAL -> sa.getState() == IkeSa.State.ESTABLISHED || sa.getState() == IkeSa.State.REKEYED
                    ? onInformational(sa, request) : null;
            default -> null;
        };
    }

    // IKE_AUTH

    private Response onIkeAuth(
            final IkeSa sa,
            final IkeMessage request) {
        final Optional<Payload> idiPayload = request.first(PayloadType.IDI);
        final Optional<Payload> authPayload = request.first(PayloadType.AUTH);
        if (idiPayload.isEmpty() || authPayload.isEmpty()) {
            // No AUTH means the client wants EAP, which Espresso does not offer.
            return authenticationFailed(sa, "<no AUTH payload: EAP is not supported>");
        }
        final IdPayload idi = IdPayload.parse(idiPayload.get().body());
        final String identity = idi.identity();
        final AuthPayload auth = AuthPayload.parse(authPayload.get().body());
        final Optional<byte[]> psk = settings_.psks().apply(identity);
        if (psk.isEmpty() || auth.method() != AuthPayload.SHARED_KEY) {
            return authenticationFailed(sa, identity);
        }

        // AUTH = prf(prf(Shared Secret, "Key Pad for IKEv2"), <InitiatorSignedOctets>), where the
        // signed octets are RealMessage1 | NonceRData | prf(SK_pi, RestOfInitIDPayload).
        final IkeSuite suite = sa.getSuite();
        final byte[] padKey = suite.prf().apply(psk.get(), KEY_PAD);
        final byte[] macedIdI = suite.prf().apply(sa.getKeys().skPi(), idi.encode());
        if (!suite.prf().verify(auth.data(), padKey, sa.getInitRequest(), sa.getNonceR(), macedIdI)) {
            return authenticationFailed(sa, identity);
        }

        final IdPayload idr = IdPayload.forIdentity(settings_.serverIdentity());
        request.first(PayloadType.IDR)
                .map(p -> IdPayload.parse(p.body()).identity())
                .filter(wanted -> !wanted.equals(settings_.serverIdentity()))
                .ifPresent(wanted -> LOG.warn(MISMATCHED_SERVER_ID, identity, wanted, settings_.serverIdentity()));
        final byte[] macedIdR = suite.prf().apply(sa.getKeys().skPr(), idr.encode());
        final byte[] ourAuth = suite.prf().apply(padKey, sa.getInitResponse(), sa.getNonceI(), macedIdR);

        sa.cancelHalfOpenTimer();
        registry_.promote(sa);
        sa.setIdentity(identity);
        sa.setState(IkeSa.State.ESTABLISHED);
        stats_.established_.increment();

        if (request.findNotify(NotifyType.INITIAL_CONTACT).isPresent()) {
            // The client has no other SAs with us: anything left over from its previous
            // connection is stale.
            for (final IkeSa stale : registry_.findEstablished(identity)) {
                if (stale != sa) {
                    LOG.info("Removing stale {} after INITIAL_CONTACT", stale);
                    delete(stale);
                }
            }
        }

        final List<Payload> payloads = Lists.newArrayList();
        payloads.add(Payload.of(PayloadType.IDR, idr.encode()));
        payloads.add(Payload.of(PayloadType.AUTH, new AuthPayload(AuthPayload.SHARED_KEY, ourAuth).encode()));
        payloads.addAll(createFirstChild(sa, request, identity));
        if (settings_.mobike() && request.findNotify(NotifyType.MOBIKE_SUPPORTED).isPresent()) {
            sa.setMobike(true);
            payloads.add(notifyPayload(NotifyPayload.of(NotifyType.MOBIKE_SUPPORTED)));
        }

        LOG.info("{} connected from {} with virtual IP {}", identity, sa.getPeer(),
                sa.getVirtualIp() != 0 ? Ipv4.format(sa.getVirtualIp()) : "-");
        scheduleIdleCheck(sa);
        return Response.of(payloads);
    }

    private Response authenticationFailed(
            final IkeSa sa,
            final String identity) {
        stats_.authFailures_.increment();
        LOG.warn("Authentication failed for '{}' from {}", identity, sa.getPeer());
        return new Response(ImmutableList.of(notifyPayload(NotifyPayload.of(NotifyType.AUTHENTICATION_FAILED))),
                () -> delete(sa));
    }

    /**
     * The CP, SA, TSi and TSr payloads that set up the first Child SA, or an error notify if it
     * cannot be created (the IKE SA stays up either way, RFC 7296 1.2).
     */
    private List<Payload> createFirstChild(
            final IkeSa sa,
            final IkeMessage request,
            final String identity) {
        final Optional<Payload> cp = request.first(PayloadType.CP);
        if (cp.isEmpty() || CpPayload.parse(cp.get().body()).cfgType() != CpPayload.CFG_REQUEST) {
            return ImmutableList.of(notifyPayload(NotifyPayload.of(NotifyType.FAILED_CP_REQUIRED)));
        }
        if (request.findNotify(NotifyType.USE_TRANSPORT_MODE).isPresent()) {
            return ImmutableList.of(notifyPayload(NotifyPayload.of(NotifyType.NO_PROPOSAL_CHOSEN)));
        }
        final Optional<Payload> saPayload = request.first(PayloadType.SA);
        final Optional<Payload> tsiPayload = request.first(PayloadType.TSI);
        final Optional<Payload> tsrPayload = request.first(PayloadType.TSR);
        if (saPayload.isEmpty() || tsiPayload.isEmpty() || tsrPayload.isEmpty()) {
            return ImmutableList.of(notifyPayload(NotifyPayload.of(NotifyType.NO_PROPOSAL_CHOSEN)));
        }
        final ProposalSelector.Selection<ChildSuite> selection = ProposalSelector.selectEsp(
                SaPayload.parse(saPayload.get().body()), ProposalSelector.DhMode.IGNORE, 0);
        if (!selection.isSelected()) {
            LOG.info("No acceptable ESP proposal from {}", identity);
            return ImmutableList.of(notifyPayload(NotifyPayload.of(NotifyType.NO_PROPOSAL_CHOSEN)));
        }

        final OptionalInt allocated = pool_.allocate(identity);
        if (allocated.isEmpty()) {
            LOG.warn("Address pool {} is exhausted", pool_.getCidr());
            return ImmutableList.of(notifyPayload(NotifyPayload.of(NotifyType.INTERNAL_ADDRESS_FAILURE)));
        }
        final int virtualIp = allocated.getAsInt();
        final Optional<TsPayload> tsi = narrowInitiator(TsPayload.parse(tsiPayload.get().body()), virtualIp);
        final Optional<TsPayload> tsr = narrowResponder(TsPayload.parse(tsrPayload.get().body()));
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
     * TSr keeps the client's IPv4 selectors (normally {@code 0.0.0.0/0}) and drops IPv6.
     */
    private static Optional<TsPayload> narrowResponder(
            final TsPayload tsr) {
        final List<TrafficSelector> ipv4 = tsr.selectors().stream()
                .filter(TrafficSelector::isIpv4)
                .collect(ImmutableList.toImmutableList());
        return ipv4.isEmpty() ? Optional.empty() : Optional.of(new TsPayload(ipv4));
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
        stats_.rekeys_.increment();
        scheduleIdleCheck(replacement);
        scheduler_.schedule(REKEYED_LINGER_MILLIS, () -> {
            if (sa.getState() == IkeSa.State.REKEYED) {
                delete(sa);
            }
        });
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
        final Optional<ChildSa> old = sa.getChildren().stream()
                .filter(c -> c.getOutboundSpi() == oldOutboundSpi)
                .findFirst();
        if (old.isEmpty()) {
            return Response.of(ImmutableList.of(notifyPayload(new NotifyPayload(SaPayload.PROTOCOL_ESP,
                    rekey.get().spi(), NotifyType.CHILD_SA_NOT_FOUND, new byte[0]))));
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
        scheduler_.schedule(REKEYED_LINGER_MILLIS, () -> removeChild(sa, old.get()));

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
            final IkeMessage request) {
        final List<Payload> payloads = Lists.newArrayList();
        Runnable afterSend = null;

        for (final Payload payload : request.all(PayloadType.DELETE)) {
            final DeletePayload delete = DeletePayload.parse(payload.body());
            if (delete.protocolId() == SaPayload.PROTOCOL_IKE) {
                LOG.info("{} disconnected", sa);
                afterSend = () -> delete(sa);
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
            // The peer address was already updated from this authenticated request.
            LOG.info("{} moved to {} (MOBIKE)", sa.getIdentity(), sa.getPeer());
            payloads.addAll(natDetection(sa.getInitiatorSpi(), sa.getResponderSpi(), sa.getPeer()));
        }
        request.findNotify(NotifyType.COOKIE2).ifPresent(cookie -> payloads.add(notifyPayload(cookie)));

        return new Response(payloads, afterSend);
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
        sa.cancelHalfOpenTimer();
        sa.setState(IkeSa.State.DELETED);
        if (registry_.remove(sa)) {
            pool_.release(sa.getVirtualIp());
            clientGone_.accept(sa.getVirtualIp());
        }
    }

    private void scheduleIdleCheck(
            final IkeSa sa) {
        final long timeout = settings_.idleTimeoutMillis();
        scheduler_.schedule(timeout, new Runnable() {
            @Override
            public void run() {
                if (sa.getState() != IkeSa.State.ESTABLISHED) {
                    return;
                }
                final long idle = scheduler_.now() - sa.getLastSeen();
                if (idle >= timeout) {
                    LOG.info("{} idle for {}s; removing", sa, idle / 1000L);
                    delete(sa);
                } else {
                    scheduler_.schedule(timeout - idle, this);
                }
            }
        });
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
