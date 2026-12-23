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
import espresso.engine.crypto.EncryptionAlgorithm;
import espresso.engine.crypto.IntegrityAlgorithm;
import espresso.engine.crypto.PrfAlgorithm;
import espresso.engine.ike.payload.SaPayload;
import espresso.engine.ike.payload.SaPayload.Proposal;
import espresso.engine.ike.payload.SaPayload.Transform;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class ProposalSelectorTest {

    @Test
    public void selectsTheProfileSuiteTest() {
        final SaPayload sa = new SaPayload(ImmutableList.of(ike(1,
                Transform.withKeyLength(SaPayload.TRANSFORM_ENCR, 20, 256),
                Transform.of(SaPayload.TRANSFORM_PRF, 5),
                Transform.of(SaPayload.TRANSFORM_DH, 19))));
        final ProposalSelector.Selection<IkeSuite> selection = ProposalSelector.selectIke(sa, 19, false);

        assertTrue(selection.isSelected());
        assertEquals(new IkeSuite(EncryptionAlgorithm.AES_GCM_16, 256, IntegrityAlgorithm.NONE,
                PrfAlgorithm.HMAC_SHA2_256, 19), selection.suite());
    }

    @Test
    public void asksForAnotherGroupWithInvalidKeTest() {
        final SaPayload sa = new SaPayload(ImmutableList.of(ike(1,
                Transform.withKeyLength(SaPayload.TRANSFORM_ENCR, 20, 256),
                Transform.of(SaPayload.TRANSFORM_PRF, 5),
                Transform.of(SaPayload.TRANSFORM_DH, 15),
                Transform.of(SaPayload.TRANSFORM_DH, 19))));
        // MODP-3072 (15) is not supported, so the initiator is asked to retry with 19.
        final ProposalSelector.Selection<IkeSuite> selection = ProposalSelector.selectIke(sa, 15, false);

        assertFalse(selection.isSelected());
        assertEquals(19, selection.invalidKeGroup());
    }

    /**
     * ECP-384 and ECP-521 cost several times what ECP-256 does, and IKE_SA_INIT's key exchange is
     * open to anyone: only 19, 31 and 14 are agreed to.
     */
    @Test
    public void refusesTheLargerNistCurvesTest() {
        for (final int group : new int[] {20, 21}) {
            final SaPayload only = new SaPayload(ImmutableList.of(ike(1,
                    Transform.withKeyLength(SaPayload.TRANSFORM_ENCR, 20, 256),
                    Transform.of(SaPayload.TRANSFORM_PRF, 5),
                    Transform.of(SaPayload.TRANSFORM_DH, group))));
            assertFalse(ProposalSelector.selectIke(only, group, false).isSelected());

            final SaPayload withFallback = new SaPayload(ImmutableList.of(ike(1,
                    Transform.withKeyLength(SaPayload.TRANSFORM_ENCR, 20, 256),
                    Transform.of(SaPayload.TRANSFORM_PRF, 5),
                    Transform.of(SaPayload.TRANSFORM_DH, group),
                    Transform.of(SaPayload.TRANSFORM_DH, 31))));
            final ProposalSelector.Selection<IkeSuite> selection =
                    ProposalSelector.selectIke(withFallback, group, false);
            assertFalse(selection.isSelected());
            assertEquals(31, selection.invalidKeGroup(), "asked to retry with Curve25519");
        }
    }

    @Test
    public void skipsUnsupportedProposalsTest() {
        // 3DES / HMAC-MD5 / MODP-1024: nothing Espresso accepts.
        final Proposal legacy = ike(1,
                Transform.withKeyLength(SaPayload.TRANSFORM_ENCR, 3, 192),
                Transform.of(SaPayload.TRANSFORM_PRF, 2),
                Transform.of(SaPayload.TRANSFORM_INTEG, 2),
                Transform.of(SaPayload.TRANSFORM_DH, 2));
        final Proposal modern = ike(2,
                Transform.withKeyLength(SaPayload.TRANSFORM_ENCR, 12, 128),
                Transform.of(SaPayload.TRANSFORM_PRF, 5),
                Transform.of(SaPayload.TRANSFORM_INTEG, 12),
                Transform.of(SaPayload.TRANSFORM_DH, 31));
        final SaPayload sa = new SaPayload(ImmutableList.of(legacy, modern));
        final ProposalSelector.Selection<IkeSuite> selection = ProposalSelector.selectIke(sa, 31, false);

        assertEquals(2, selection.proposal().number());
        assertEquals(IntegrityAlgorithm.HMAC_SHA2_256_128, selection.suite().integrity());
    }

    @Test
    public void cbcWithoutIntegrityIsRejectedTest() {
        final SaPayload sa = new SaPayload(ImmutableList.of(ike(1,
                Transform.withKeyLength(SaPayload.TRANSFORM_ENCR, 12, 256),
                Transform.of(SaPayload.TRANSFORM_PRF, 5),
                Transform.of(SaPayload.TRANSFORM_DH, 19))));

        assertFalse(ProposalSelector.selectIke(sa, 19, false).isSelected());
    }

    @Test
    public void espIgnoresDhInIkeAuthButRequiresItWithKeTest() {
        final SaPayload sa = new SaPayload(ImmutableList.of(esp(1,
                Transform.withKeyLength(SaPayload.TRANSFORM_ENCR, 20, 256),
                Transform.of(SaPayload.TRANSFORM_DH, 19),
                Transform.of(SaPayload.TRANSFORM_ESN, 0))));

        assertEquals(0, ProposalSelector.selectEsp(sa, ProposalSelector.DhMode.IGNORE, 0).suite().dhGroup());
        assertEquals(19, ProposalSelector.selectEsp(sa, ProposalSelector.DhMode.REQUIRED, 19).suite().dhGroup());
        assertFalse(ProposalSelector.selectEsp(sa, ProposalSelector.DhMode.NONE, 0).isSelected());
        assertEquals(19, ProposalSelector.selectEsp(sa, ProposalSelector.DhMode.REQUIRED, 20).invalidKeGroup());
    }

    /**
     * ESP SPIs 0-255 are reserved; 0 would also read as the non-ESP marker on the NAT-T port.
     */
    @Test
    public void reservedEspSpisAreRefusedTest() {
        for (final int spi : new int[] {0, 1, 255}) {
            final SaPayload sa = new SaPayload(ImmutableList.of(gcmEsp(spi)));
            assertFalse(ProposalSelector.selectEsp(sa, ProposalSelector.DhMode.IGNORE, 0).isSelected(), "SPI " + spi);
        }

        final SaPayload ok = new SaPayload(ImmutableList.of(gcmEsp(256)));
        assertTrue(ProposalSelector.selectEsp(ok, ProposalSelector.DhMode.IGNORE, 0).isSelected());
    }

    /**
     * An IKE SA rekey must name a new, non-zero initiator SPI.
     */
    @Test
    public void ikeRekeyWithZeroSpiIsRefusedTest() {
        final List<Transform> transforms = ImmutableList.of(
                Transform.withKeyLength(SaPayload.TRANSFORM_ENCR, 20, 256),
                Transform.of(SaPayload.TRANSFORM_PRF, 5),
                Transform.of(SaPayload.TRANSFORM_DH, 19));
        final SaPayload sa = new SaPayload(ImmutableList.of(
                new Proposal(1, SaPayload.PROTOCOL_IKE, new byte[8], transforms)));

        assertFalse(ProposalSelector.selectIke(sa, 19, true).isSelected());
    }

    /**
     * ChaCha20-Poly1305 (RFC 7634) has no Key Length attribute: offered without one it is selected
     * with a 256-bit key; with one, the transform is malformed and skipped.
     */
    @Test
    public void chachaIsSelectedOnlyWithoutKeyLengthTest() {
        final List<Transform> chacha = ImmutableList.of(
                Transform.of(SaPayload.TRANSFORM_ENCR, 28),
                Transform.of(SaPayload.TRANSFORM_PRF, 5),
                Transform.of(SaPayload.TRANSFORM_DH, 19));
        final SaPayload offered = new SaPayload(ImmutableList.of(ike(1, chacha.toArray(new Transform[0]))));
        final ProposalSelector.Selection<IkeSuite> selected = ProposalSelector.selectIke(offered, 19, false);
        assertEquals(new IkeSuite(EncryptionAlgorithm.CHACHA20_POLY1305, 256, IntegrityAlgorithm.NONE,
                PrfAlgorithm.HMAC_SHA2_256, 19), selected.suite());
        assertEquals(-1, selected.suite().transforms().get(0).keyLength(), "echoed without a Key Length");

        final SaPayload withKeyLength = new SaPayload(ImmutableList.of(ike(1,
                Transform.withKeyLength(SaPayload.TRANSFORM_ENCR, 28, 256),
                Transform.of(SaPayload.TRANSFORM_PRF, 5),
                Transform.of(SaPayload.TRANSFORM_DH, 19))));
        assertFalse(ProposalSelector.selectIke(withKeyLength, 19, false).isSelected());
    }

    @Test
    public void espRequiresNoEsnTest() {
        final SaPayload sa = new SaPayload(ImmutableList.of(esp(1,
                Transform.withKeyLength(SaPayload.TRANSFORM_ENCR, 20, 256),
                Transform.of(SaPayload.TRANSFORM_ESN, 1))));

        assertFalse(ProposalSelector.selectEsp(sa, ProposalSelector.DhMode.IGNORE, 0).isSelected());
    }

    private static Proposal ike(
            final int number,
            final Transform... transforms) {
        return new Proposal(number, SaPayload.PROTOCOL_IKE, new byte[0], ImmutableList.copyOf(transforms));
    }

    private static Proposal esp(
            final int number,
            final Transform... transforms) {
        return new Proposal(number, SaPayload.PROTOCOL_ESP, new byte[] {1, 2, 3, 4}, ImmutableList.copyOf(transforms));
    }

    private static Proposal gcmEsp(
            final int spi) {
        final List<Transform> transforms = ImmutableList.of(
                Transform.withKeyLength(SaPayload.TRANSFORM_ENCR, 20, 256),
                Transform.of(SaPayload.TRANSFORM_ESN, 0));
        return new Proposal(1, SaPayload.PROTOCOL_ESP, Ints.toByteArray(spi), transforms);
    }

}
