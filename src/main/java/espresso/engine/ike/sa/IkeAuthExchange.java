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
import espresso.engine.crypto.PrfAlgorithm;
import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.NotifyType;
import espresso.engine.ike.Payload;
import espresso.engine.ike.PayloadType;
import espresso.engine.ike.payload.AuthPayload;
import espresso.engine.ike.payload.CpPayload;
import espresso.engine.ike.payload.IdPayload;
import espresso.engine.ike.payload.NotifyPayload;
import espresso.engine.ike.payload.SaPayload;
import espresso.engine.ike.payload.TsPayload;
import espresso.engine.ike.payload.TsPayload.TrafficSelector;
import espresso.engine.ike.sa.IkeResponder.Closed;
import espresso.engine.ike.sa.IkeResponder.Listener;
import espresso.engine.ike.sa.IkeResponder.Ppk;
import espresso.engine.ike.sa.IkeResponder.Settings;
import espresso.engine.ike.sa.IkeResponder.Stats;
import espresso.engine.net.AddressPool;
import espresso.engine.net.Cidr;
import espresso.engine.net.Ipv4;
import espresso.util.Logs;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.annotation.Nullable;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;

import static espresso.engine.ike.sa.ResponderUtils.childSaPayload;
import static espresso.engine.ike.sa.ResponderUtils.notifyPayload;

/**
 * IKE_AUTH (RFC 7296 1.2) with a pre-shared key, optionally mixed with a post-quantum preshared
 * key (RFC 8784): authenticates the client and sets up its first Child SA, with a virtual IP from
 * the pool and traffic selectors narrowed to it and the configured routes. Confined to the event
 * loop.
 */
final class IkeAuthExchange {

    private static final Logger LOG = LoggerFactory.getLogger(IkeAuthExchange.class);

    private static final String MISMATCHED_SERVER_ID =
            "{} expects server identity '{}', but espresso.ike.server-id is '{}'; the client will reject us";

    private static final byte[] KEY_PAD = "Key Pad for IKEv2".getBytes(StandardCharsets.US_ASCII);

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

    private final ExchangeContext context_;
    private final Settings settings_;
    private final SaRegistry registry_;
    private final AddressPool pool_;
    private final Listener listener_;
    private final Stats stats_;

    /* package */ IkeAuthExchange(
            final ExchangeContext context) {
        context_ = context;
        settings_ = context.getSettings();
        registry_ = context.getRegistry();
        pool_ = context.getPool();
        listener_ = context.getListener();
        stats_ = context.getStats();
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

    /* package */ Response onIkeAuth(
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
        final byte[] sentAuthData = parsed.auth().data();
        final byte[] authData = ppk.map(PpkDecision::authData).orElse(sentAuthData);
        final byte[] padKey = suite.prf().apply(psk.orElse(UNKNOWN_CLIENT_KEY), KEY_PAD);
        final byte[] idI = parsed.idi().encode();
        final byte[] macedIdI = suite.prf().apply(keys.skPi(), idI);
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
                    () -> context_.delete(sa));
        }

        final IdPayload idr = IdPayload.forIdentity(settings_.serverIdentity());
        warnIfMismatchedServerId(parsed.requestedServerId(), identity);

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
        stats_.countEstablished();

        if (parsed.initialContact()) {
            // The client has no other SAs with us: anything left over from its previous
            // connection is stale.
            removeStale(sa, identity);
        }

        context_.enforceSaLimit(sa, identity);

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
        context_.scheduleIdleCheck(sa);
        final InetAddress source = sa.getPeer().getAddress();
        context_.getKnownSources().remember(source);
        listener_.connected(sa);

        return Response.of(payloads);
    }

    /**
     * Closes {@code identity}'s IKE SAs other than {@code sa}, logging how long ago each last
     * heard from the client, and what it last asked: see {@link ClientTrace}.
     */
    private void removeStale(
            final IkeSa sa,
            final String identity) {
        final long now = context_.getScheduler().now();
        for (final IkeSa stale : registry_.findActive(identity)) {
            if (stale != sa) {
                LOG.info("Removing stale {} after INITIAL_CONTACT; last heard from {}s ago", stale,
                        (now - stale.getLastSeen()) / 1000L);
                stale.getTrace().startedOver(stale, now);
                context_.close(stale, Closed.REPLACED);
            }
        }
    }

    /**
     * Warns if the client asked for a server identity other than ours, which it will then reject.
     */
    private void warnIfMismatchedServerId(
            @Nullable final String requestedServerId,
            final String identity) {
        if (requestedServerId != null && !requestedServerId.equals(settings_.serverIdentity())) {
            LOG.warn(MISMATCHED_SERVER_ID, Logs.safe(identity), Logs.safe(requestedServerId),
                    settings_.serverIdentity());
        }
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
            final byte[] authData = parsed.auth().data();
            return required ? Optional.empty() : Optional.of(new PpkDecision(sa.getKeys(), authData, false));
        }

        if (parsed.ppkIdentity() == null) {
            return Optional.empty();
        }

        if (ppk.isPresent() && namesPpk(parsed.ppkIdentity(), identity)) {
            final PrfAlgorithm prf = sa.getSuite().prf();
            final IkeKeys withPpk = sa.getKeys().withPpk(prf, ppk.get().key());
            final byte[] authData = parsed.auth().data();

            return Optional.of(new PpkDecision(withPpk, authData, true));
        }

        if (!required && parsed.noPpkAuth() != null) {
            return Optional.of(new PpkDecision(sa.getKeys(), parsed.noPpkAuth(), false));
        }

        return Optional.empty();
    }

    private Response authenticationFailed(
            final IkeSa sa,
            final String identity) {
        stats_.countAuthFailure();
        LOG.warn("Authentication failed for '{}' from {}", Logs.safe(identity), sa.getPeer());
        listener_.authenticationFailed(identity, sa.getPeer());

        return new Response(ImmutableList.of(notifyPayload(NotifyPayload.of(NotifyType.AUTHENTICATION_FAILED))),
                () -> context_.delete(sa));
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
        final SaPayload.Proposal proposal = selection.proposal();
        final int outboundSpi = ByteBuffer.wrap(proposal.spi()).getInt();
        final ChildSa child = context_.newChild(sa, suite, outboundSpi, null, sa.getNonceI(), sa.getNonceR(),
                tsi.get(), tsr.get());
        sa.setVirtualIp(virtualIp);
        registry_.bindVirtualIp(virtualIp, sa);

        final CpPayload reply = new CpPayload(CpPayload.CFG_REPLY, ImmutableList.of(
                new CpPayload.Attribute(CpPayload.INTERNAL_IP4_ADDRESS, Ipv4.toBytes(virtualIp)),
                new CpPayload.Attribute(CpPayload.INTERNAL_IP4_DNS, Ipv4.toBytes(settings_.dnsServer()))));
        return ImmutableList.of(
                Payload.of(PayloadType.CP, reply.encode()),
                Payload.of(PayloadType.SA, childSaPayload(proposal.number(), child)),
                Payload.of(PayloadType.TSI, tsi.get().encode()),
                Payload.of(PayloadType.TSR, tsr.get().encode()));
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

    /**
     * How IKE_AUTH authenticates: with which keys, checking which AUTH data, and whether a
     * post-quantum preshared key is mixed in.
     */
    private record PpkDecision(
            @Nullable IkeKeys keys,
            @Nullable byte[] authData,
            boolean used) {

    }

    /**
     * The payloads of an IKE_AUTH request, all parsed up front. Nothing in the handler may fail
     * once it starts changing state, or a malformed payload could leave an SA half updated with
     * its virtual IP leaked (the Java counterpart of the parsing crashes in Libreswan's
     * CVE-2023-23009 and CVE-2023-38710).
     */
    private record AuthRequest(
            @Nullable IdPayload idi,
            @Nullable AuthPayload auth,
            @Nullable String requestedServerId,
            @Nullable CpPayload cp,
            @Nullable SaPayload sa,
            @Nullable TsPayload tsi,
            @Nullable TsPayload tsr,
            boolean initialContact,
            boolean mobike,
            boolean transportMode,
            @Nullable byte[] ppkIdentity,
            @Nullable byte[] noPpkAuth) {

        public static AuthRequest parse(
                final IkeMessage request) {
            final List<NotifyPayload> notifies = request.notifies();
            final Optional<Payload> idiPayload = request.first(PayloadType.IDI);
            final Optional<Payload> authPayload = request.first(PayloadType.AUTH);
            final Optional<Payload> idrPayload = request.first(PayloadType.IDR);
            final Optional<Payload> cpPayload = request.first(PayloadType.CP);
            final Optional<Payload> saPayload = request.first(PayloadType.SA);
            final Optional<Payload> tsiPayload = request.first(PayloadType.TSI);
            final Optional<Payload> tsrPayload = request.first(PayloadType.TSR);

            // Parsed in this order, each payload in full, before anything changes.
            return new AuthRequest(
                    idiPayload.map(p -> IdPayload.parse(p.body())).orElse(null),
                    authPayload.map(p -> AuthPayload.parse(p.body())).orElse(null),
                    idrPayload.map(p -> IdPayload.parse(p.body()).identity()).orElse(null),
                    cpPayload.map(p -> CpPayload.parse(p.body())).orElse(null),
                    saPayload.map(p -> SaPayload.parse(p.body())).orElse(null),
                    tsiPayload.map(p -> TsPayload.parse(p.body())).orElse(null),
                    tsrPayload.map(p -> TsPayload.parse(p.body())).orElse(null),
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

}
