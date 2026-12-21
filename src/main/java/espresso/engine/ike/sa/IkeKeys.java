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

import com.google.common.primitives.Longs;
import espresso.engine.crypto.Bytes;
import espresso.engine.crypto.PacketCipher;
import espresso.engine.crypto.PrfAlgorithm;

import static com.google.common.base.Preconditions.checkNotNull;
import static com.google.common.primitives.Bytes.concat;

/**
 * The keys of one IKE SA (RFC 7296 2.14):
 * {@code {SK_d | SK_ai | SK_ar | SK_ei | SK_er | SK_pi | SK_pr} = prf+(SKEYSEED, Ni | Nr | SPIi | SPIr)}.
 *
 * <p>{@code skD}: derives Child SA keys and the next IKE SA's SKEYSEED. {@code skPi}: MACs the
 * initiator's ID in its AUTH. {@code skPr}: MACs our ID in our AUTH. {@code inbound}: protects
 * initiator → responder messages (SK_ei, SK_ai). {@code outbound}: protects responder → initiator
 * messages (SK_er, SK_ar).
 */
public record IkeKeys(
        byte[] skD,
        byte[] skPi,
        byte[] skPr,
        PacketCipher inbound,
        PacketCipher outbound) {

    public IkeKeys {
        checkNotNull(skD, "Sk d cannot be null.");
        checkNotNull(skPi, "Sk pi cannot be null.");
        checkNotNull(skPr, "Sk pr cannot be null.");
        checkNotNull(inbound, "Inbound cannot be null.");
        checkNotNull(outbound, "Outbound cannot be null.");
    }

    /**
     * Derives the keys of a new IKE SA from IKE_SA_INIT.
     */
    public static IkeKeys derive(
            final IkeSuite suite,
            final byte[] sharedSecret,
            final byte[] nonceI,
            final byte[] nonceR,
            final long spiI,
            final long spiR) {
        final byte[] skeyseed = suite.prf().apply(concat(nonceI, nonceR), sharedSecret);
        return expand(suite, skeyseed, nonceI, nonceR, spiI, spiR);
    }

    /**
     * Derives the keys of the IKE SA that replaces an old one (RFC 7296 2.18):
     * {@code SKEYSEED = prf(SK_d (old), g^ir (new) | Ni | Nr)}.
     */
    public static IkeKeys deriveRekey(
            final PrfAlgorithm oldPrf,
            final byte[] oldSkD,
            final IkeSuite suite,
            final byte[] sharedSecret,
            final byte[] nonceI,
            final byte[] nonceR,
            final long spiI,
            final long spiR) {
        final byte[] skeyseed = oldPrf.apply(oldSkD, sharedSecret, nonceI, nonceR);
        return expand(suite, skeyseed, nonceI, nonceR, spiI, spiR);
    }

    /**
     * Mixes a post-quantum preshared key into SK_d, SK_pi and SK_pr (RFC 8784 3):
     * {@code SK_d = prf+(PPK, SK_d')}, likewise SK_pi and SK_pr, each as long as before. SK_e
     * and SK_a are left alone. Done once, for the IKE SA IKE_AUTH creates: Child SAs and rekeyed
     * IKE SAs derive from the mixed SK_d, so they inherit the protection without mixing again.
     */
    public IkeKeys withPpk(
            final PrfAlgorithm prf,
            final byte[] ppk) {
        return new IkeKeys(prf.plus(ppk, skD, skD.length), prf.plus(ppk, skPi, skPi.length),
                prf.plus(ppk, skPr, skPr.length), inbound, outbound);
    }

    private static IkeKeys expand(
            final IkeSuite suite,
            final byte[] skeyseed,
            final byte[] nonceI,
            final byte[] nonceR,
            final long spiI,
            final long spiR) {
        final int prfLength = suite.prf().getOutputLength();
        final int integLength = suite.integrity().getKeyLength();
        final int encrLength = suite.encryptionKeyMaterialLength();
        final int total = 3 * prfLength + 2 * integLength + 2 * encrLength;

        final byte[] keymat = suite.prf().plus(skeyseed,
                concat(nonceI, nonceR, Longs.toByteArray(spiI), Longs.toByteArray(spiR)), total);
        int offset = 0;
        final byte[] skD = Bytes.slice(keymat, offset, prfLength);
        offset += prfLength;
        final byte[] skAi = Bytes.slice(keymat, offset, integLength);
        offset += integLength;
        final byte[] skAr = Bytes.slice(keymat, offset, integLength);

        offset += integLength;
        final byte[] skEi = Bytes.slice(keymat, offset, encrLength);
        offset += encrLength;
        final byte[] skEr = Bytes.slice(keymat, offset, encrLength);
        offset += encrLength;

        final byte[] skPi = Bytes.slice(keymat, offset, prfLength);
        offset += prfLength;
        final byte[] skPr = Bytes.slice(keymat, offset, prfLength);

        return new IkeKeys(skD, skPi, skPr,
                PacketCipher.create(suite.encryption(), suite.keyBits(), skEi, suite.integrity(), skAi),
                PacketCipher.create(suite.encryption(), suite.keyBits(), skEr, suite.integrity(), skAr));
    }

}
