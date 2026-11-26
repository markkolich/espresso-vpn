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
import espresso.crypto.EncryptionAlgorithm;
import espresso.crypto.IntegrityAlgorithm;
import espresso.crypto.PrfAlgorithm;
import espresso.ike.payload.SaPayload;
import espresso.ike.payload.SaPayload.Proposal;
import espresso.ike.payload.SaPayload.Transform;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class ProposalSelectorTest {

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

    @Test
    public void selectsTheProfileSuite() {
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
    public void asksForAnotherGroupWithInvalidKe() {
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

    @Test
    public void skipsUnsupportedProposals() {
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
    public void cbcWithoutIntegrityIsRejected() {
        final SaPayload sa = new SaPayload(ImmutableList.of(ike(1,
                Transform.withKeyLength(SaPayload.TRANSFORM_ENCR, 12, 256),
                Transform.of(SaPayload.TRANSFORM_PRF, 5),
                Transform.of(SaPayload.TRANSFORM_DH, 19))));

        assertFalse(ProposalSelector.selectIke(sa, 19, false).isSelected());
    }

    @Test
    public void espIgnoresDhInIkeAuthButRequiresItWithKe() {
        final SaPayload sa = new SaPayload(ImmutableList.of(esp(1,
                Transform.withKeyLength(SaPayload.TRANSFORM_ENCR, 20, 256),
                Transform.of(SaPayload.TRANSFORM_DH, 19),
                Transform.of(SaPayload.TRANSFORM_ESN, 0))));

        assertEquals(0, ProposalSelector.selectEsp(sa, ProposalSelector.DhMode.IGNORE, 0).suite().dhGroup());
        assertEquals(19, ProposalSelector.selectEsp(sa, ProposalSelector.DhMode.REQUIRED, 19).suite().dhGroup());
        assertFalse(ProposalSelector.selectEsp(sa, ProposalSelector.DhMode.NONE, 0).isSelected());
        assertEquals(19, ProposalSelector.selectEsp(sa, ProposalSelector.DhMode.REQUIRED, 20).invalidKeGroup());
    }

    @Test
    public void espRequiresNoEsn() {
        final SaPayload sa = new SaPayload(ImmutableList.of(esp(1,
                Transform.withKeyLength(SaPayload.TRANSFORM_ENCR, 20, 256),
                Transform.of(SaPayload.TRANSFORM_ESN, 1))));

        assertFalse(ProposalSelector.selectEsp(sa, ProposalSelector.DhMode.IGNORE, 0).isSelected());
    }

}
