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
import com.google.common.collect.ImmutableSet;
import espresso.engine.crypto.EncryptionAlgorithm;
import espresso.engine.crypto.IntegrityAlgorithm;
import espresso.engine.crypto.KeyExchange;
import espresso.engine.crypto.PrfAlgorithm;
import espresso.engine.ike.payload.SaPayload;
import espresso.engine.ike.payload.SaPayload.Proposal;
import espresso.engine.ike.payload.SaPayload.Transform;

import javax.annotation.Nullable;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Set;

/**
 * Picks the first acceptable proposal from an initiator's SA payload (RFC 7296 2.7). Within a
 * proposal, the first acceptable transform of each type wins.
 */
public final class ProposalSelector {

    private static final int INTEG_NONE = 0;
    private static final int DH_NONE = 0;
    private static final int ESN_NONE = 0;
    private static final int ESP_SPI_LENGTH = 4;

    /**
     * ESP SPIs 0-255 are reserved (RFC 4303 2.1). Zero would also be read as the non-ESP marker on
     * the NAT-T port, turning our ESP packets into "IKE" at the client.
     */
    private static final int MIN_ESP_SPI = 256;
    private static final int IKE_SPI_LENGTH = 8;

    /**
     * The DH groups agreed to, for IKE and Child SAs: ECP-256 (what generated profiles pin),
     * Curve25519 and MODP-2048. The larger NIST curves {@link KeyExchange} also supports, ECP-384
     * and ECP-521, cost several times as much each, and IKE_SA_INIT's key exchange is the one
     * costly thing anyone may ask for before authenticating, on the event loop every tunnel shares.
     */
    private static final Set<Integer> ACCEPTED_GROUPS = ImmutableSet.of(
            KeyExchange.ECP_256,
            KeyExchange.CURVE25519,
            KeyExchange.MODP_2048);

    private ProposalSelector() {
    }

    /**
     * What to do with Diffie-Hellman transforms in an ESP proposal.
     */
    public enum DhMode {
        /**
         * IKE_AUTH: there is no KE payload, so DH transforms are ignored (RFC 7296 1.2).
         */
        IGNORE,
        /**
         * CREATE_CHILD_SA without KE: only proposals that need no DH are acceptable.
         */
        NONE,
        /**
         * CREATE_CHILD_SA with KE: the proposal must offer the KE payload's group.
         */
        REQUIRED
    }

    /**
     * The outcome of selection.
     *
     * <p>{@code proposal}: the selected proposal, or null. {@code suite}: the selected algorithms,
     * or null. {@code invalidKeGroup}: when no proposal matched only because of the KE group, the
     * group the initiator should retry with (for INVALID_KE_PAYLOAD), else 0. {@code T}:
     * {@link IkeSuite} or {@link ChildSuite}.
     */
    public record Selection<T>(
            @Nullable Proposal proposal,
            @Nullable T suite,
            int invalidKeGroup) {

        public boolean isSelected() {
            return suite != null;
        }

    }

    /**
     * Selects an IKE SA proposal, for IKE_SA_INIT or an IKE SA rekey.
     *
     * <p>{@code keGroup}: the group of the initiator's KE payload. {@code rekey}: true for a
     * CREATE_CHILD_SA IKE rekey, where proposals carry an 8 byte SPI.
     */
    public static Selection<IkeSuite> selectIke(
            final SaPayload sa,
            final int keGroup,
            final boolean rekey) {
        int fallbackGroup = 0;
        for (final Proposal proposal : sa.proposals()) {
            if (proposal.protocolId() != SaPayload.PROTOCOL_IKE
                    || proposal.spi().length != (rekey ? IKE_SPI_LENGTH : 0)
                    || (rekey && ByteBuffer.wrap(proposal.spi()).getLong() == 0L)) {
                continue;
            }

            final Optional<Transform> encr = selectEncryption(proposal);
            final Optional<PrfAlgorithm> prf = proposal.ofType(SaPayload.TRANSFORM_PRF).stream()
                    .filter(t -> !t.unknownAttributes())
                    .map(t -> PrfAlgorithm.of(t.id()))
                    .flatMap(Optional::stream)
                    .findFirst();
            if (encr.isEmpty() || prf.isEmpty()) {
                continue;
            }

            final EncryptionAlgorithm encryption = EncryptionAlgorithm.of(encr.get().id()).orElseThrow();
            final Optional<IntegrityAlgorithm> integ = selectIntegrity(proposal, encryption);
            if (integ.isEmpty()) {
                continue;
            }

            final List<Integer> groups = supportedGroups(proposal);
            if (groups.isEmpty()) {
                continue;
            }

            if (groups.contains(keGroup)) {
                return new Selection<>(proposal, new IkeSuite(encryption, encryption.keyBits(encr.get().keyLength()),
                        integ.get(),
                        prf.get(), keGroup), 0);
            }

            if (fallbackGroup == 0) {
                fallbackGroup = groups.get(0);
            }
        }

        return new Selection<>(null, null, fallbackGroup);
    }

    /**
     * Selects an ESP Child SA proposal.
     *
     * <p>{@code dhMode}: how to treat DH transforms. {@code keGroup}: the KE payload's group when
     * {@code dhMode} is {@link DhMode#REQUIRED}.
     */
    public static Selection<ChildSuite> selectEsp(
            final SaPayload sa,
            final DhMode dhMode,
            final int keGroup) {
        int fallbackGroup = 0;
        for (final Proposal proposal : sa.proposals()) {
            if (proposal.protocolId() != SaPayload.PROTOCOL_ESP || proposal.spi().length != ESP_SPI_LENGTH
                    || Integer.compareUnsigned(ByteBuffer.wrap(proposal.spi()).getInt(), MIN_ESP_SPI) < 0) {
                continue;
            }

            final Optional<Transform> encr = selectEncryption(proposal);
            if (encr.isEmpty() || !acceptsNoEsn(proposal)) {
                continue;
            }

            final EncryptionAlgorithm encryption = EncryptionAlgorithm.of(encr.get().id()).orElseThrow();
            final Optional<IntegrityAlgorithm> integ = selectIntegrity(proposal, encryption);
            if (integ.isEmpty()) {
                continue;
            }

            final OptionalInt group = selectChildGroup(proposal, dhMode, keGroup);
            if (group.isPresent()) {
                return new Selection<>(proposal, new ChildSuite(encryption, encryption.keyBits(encr.get().keyLength()),
                        integ.get(),
                        group.getAsInt()), 0);
            }

            if (dhMode == DhMode.REQUIRED && fallbackGroup == 0) {
                fallbackGroup = supportedGroups(proposal).stream().findFirst().orElse(0);
            }
        }

        return new Selection<>(null, null, fallbackGroup);
    }

    private static OptionalInt selectChildGroup(
            final Proposal proposal,
            final DhMode dhMode,
            final int keGroup) {
        final List<Transform> dh = proposal.ofType(SaPayload.TRANSFORM_DH);
        return switch (dhMode) {
            case IGNORE -> OptionalInt.of(DH_NONE);
            case NONE -> (dh.isEmpty() || dh.stream().anyMatch(t -> t.id() == DH_NONE))
                    ? OptionalInt.of(DH_NONE) : OptionalInt.empty();
            case REQUIRED -> supportedGroups(proposal).contains(keGroup)
                    ? OptionalInt.of(keGroup) : OptionalInt.empty();
        };
    }

    private static Optional<Transform> selectEncryption(
            final Proposal proposal) {
        return proposal.ofType(SaPayload.TRANSFORM_ENCR).stream()
                .filter(t -> !t.unknownAttributes())
                .filter(t -> EncryptionAlgorithm.of(t.id())
                        .map(alg -> alg.acceptsKeyLengthAttribute(t.keyLength()))
                        .orElse(false))
                .findFirst();
    }

    private static Optional<IntegrityAlgorithm> selectIntegrity(
            final Proposal proposal,
            final EncryptionAlgorithm encryption) {
        final List<Transform> integ = proposal.ofType(SaPayload.TRANSFORM_INTEG);
        if (encryption.isAead()) {
            return (integ.isEmpty() || integ.stream().anyMatch(t -> t.id() == INTEG_NONE))
                    ? Optional.of(IntegrityAlgorithm.NONE) : Optional.empty();
        }

        return integ.stream()
                .filter(t -> !t.unknownAttributes() && t.id() != INTEG_NONE)
                .map(t -> IntegrityAlgorithm.of(t.id()))
                .flatMap(Optional::stream)
                .findFirst();
    }

    private static List<Integer> supportedGroups(
            final Proposal proposal) {
        return proposal.ofType(SaPayload.TRANSFORM_DH).stream()
                .filter(t -> !t.unknownAttributes())
                .map(Transform::id)
                .filter(ACCEPTED_GROUPS::contains)
                .collect(ImmutableList.toImmutableList());
    }

    private static boolean acceptsNoEsn(
            final Proposal proposal) {
        final List<Transform> esn = proposal.ofType(SaPayload.TRANSFORM_ESN);
        return esn.isEmpty() || esn.stream().anyMatch(t -> t.id() == ESN_NONE);
    }

}
