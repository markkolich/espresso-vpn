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
import com.google.common.primitives.Longs;
import espresso.engine.crypto.Bytes;
import espresso.engine.crypto.KeyExchange;
import espresso.engine.crypto.PrfAlgorithm;
import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.NotifyType;
import espresso.engine.ike.Payload;
import espresso.engine.ike.PayloadType;
import espresso.engine.ike.payload.KePayload;
import espresso.engine.ike.payload.NotifyPayload;
import espresso.engine.ike.payload.SaPayload;
import espresso.engine.ike.sa.IkeResponder.Stats;
import espresso.engine.loop.Scheduler;
import espresso.util.Logs;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Optional;

import static espresso.engine.ike.sa.ResponderUtils.NONCE_LENGTH;
import static espresso.engine.ike.sa.ResponderUtils.childSaPayload;
import static espresso.engine.ike.sa.ResponderUtils.groupBytes;
import static espresso.engine.ike.sa.ResponderUtils.hasValidNonceLength;
import static espresso.engine.ike.sa.ResponderUtils.notifyPayload;

/**
 * CREATE_CHILD_SA (RFC 7296 1.3): rekeys of a Child SA, with or without a fresh Diffie-Hellman,
 * and of the IKE SA itself. New Child SAs beyond the one tunnel are refused, and a device's
 * requests are rationed ({@link RekeyLimiter}) before any key exchange. Confined to the event
 * loop.
 */
final class CreateChildSaExchange {

    private static final Logger LOG = LoggerFactory.getLogger(CreateChildSaExchange.class);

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

    private static final int ESP_SPI_LENGTH = 4;
    private static final int IKE_SPI_LENGTH = 8;

    /**
     * How long a rekeyed SA lingers if the client never deletes it.
     */
    private static final long REKEYED_LINGER_MILLIS = 60_000L;

    private final ExchangeContext context_;
    private final SaRegistry registry_;
    private final Scheduler scheduler_;
    private final Stats stats_;
    // CREATE_CHILD_SA requests per device, each of which may cost a Diffie-Hellman.
    private final RekeyLimiter rekeys_;

    /* package */ CreateChildSaExchange(
            final ExchangeContext context) {
        rekeys_ = new RekeyLimiter(REKEY_BURST, REKEY_INTERVAL_MILLIS);

        context_ = context;
        registry_ = context.getRegistry();
        scheduler_ = context.getScheduler();
        stats_ = context.getStats();
    }

    /* package */ Response onCreateChildSa(
            final IkeSa sa,
            final IkeMessage request) {
        final Optional<Payload> saPayload = request.first(PayloadType.SA);
        final Optional<Payload> nonce = request.first(PayloadType.NONCE);
        if (saPayload.isEmpty() || nonce.isEmpty()) {
            return Response.error(NotifyType.INVALID_SYNTAX);
        }

        final byte[] nonceI = nonce.get().body();
        if (!hasValidNonceLength(nonceI)) {
            return Response.error(NotifyType.INVALID_SYNTAX);
        }

        final SaPayload offered = SaPayload.parse(saPayload.get().body());
        final Optional<KePayload> ke = request.first(PayloadType.KE).map(p -> KePayload.parse(p.body()));
        if (!rekeys_.tryAcquire(sa.getIdentity(), scheduler_.now())) {
            // Before any key exchange. The client may try again later (RFC 7296 2.25); its SAs
            // are untouched. One refused for minutes should close its IKE SA (2.25 again) and
            // connect anew, which IKE_SA_INIT's limits ration and which lands in the same bucket.
            stats_.countRekeyRefused();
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
        final SaPayload.Proposal proposal = selection.proposal();
        final long spiI = ByteBuffer.wrap(proposal.spi()).getLong();
        final long spiR = registry_.newResponderSpi();
        final PrfAlgorithm prf = sa.getSuite().prf();
        final byte[] skD = sa.getKeys().skD();
        final IkeKeys keys = IkeKeys.deriveRekey(prf, skD, suite, sharedSecret, nonceI, nonceR, spiI, spiR);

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
        context_.enforceSaLimit(replacement, replacement.getIdentity());
        stats_.countRekey();
        context_.scheduleIdleCheck(replacement);
        sa.setLingerTimer(scheduler_.schedule(REKEYED_LINGER_MILLIS, () -> {
            if (sa.getState() == IkeSa.State.REKEYED) {
                context_.delete(sa);
            }
        }));
        LOG.info("Rekeyed {} as {}", sa, replacement);

        final SaPayload.Proposal accepted = new SaPayload.Proposal(proposal.number(),
                SaPayload.PROTOCOL_IKE, Longs.toByteArray(spiR), suite.transforms());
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
        final SaPayload.Proposal proposal = selection.proposal();
        final int outboundSpi = ByteBuffer.wrap(proposal.spi()).getInt();
        final ChildSa replacement = context_.newChild(sa, suite, outboundSpi, sharedSecret, nonceI, nonceR,
                old.get().getTsi(), old.get().getTsr());
        old.get().retire();
        stats_.countRekey();
        // Cancelled if the IKE SA is deleted first (IkeSa.cancelTimers), so it holds nothing.
        old.get().setLingerTimer(scheduler_.schedule(REKEYED_LINGER_MILLIS, () -> context_.removeChild(sa, old.get())));

        final List<Payload> payloads = Lists.newArrayList();
        payloads.add(Payload.of(PayloadType.SA, childSaPayload(proposal.number(), replacement)));
        payloads.add(Payload.of(PayloadType.NONCE, nonceR));
        if (keyExchange != null) {
            payloads.add(Payload.of(PayloadType.KE, new KePayload(suite.dhGroup(),
                    keyExchange.getPublicValue()).encode()));
        }

        final byte[] tsi = replacement.getTsi().encode();
        final byte[] tsr = replacement.getTsr().encode();
        payloads.add(Payload.of(PayloadType.TSI, tsi));
        payloads.add(Payload.of(PayloadType.TSR, tsr));

        return Response.of(payloads);
    }

}
