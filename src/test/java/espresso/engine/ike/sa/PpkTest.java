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

import espresso.engine.crypto.Bytes;
import espresso.engine.crypto.EncryptionAlgorithm;
import espresso.engine.crypto.IntegrityAlgorithm;
import espresso.engine.crypto.KeyExchange;
import espresso.engine.crypto.PrfAlgorithm;
import org.junit.jupiter.api.Test;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;

import static com.google.common.primitives.Bytes.concat;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class PpkTest {

    private static final IkeSuite SUITE = new IkeSuite(EncryptionAlgorithm.CHACHA20_POLY1305, 256,
            IntegrityAlgorithm.NONE, PrfAlgorithm.HMAC_SHA2_256, KeyExchange.ECP_256);

    /**
     * RFC 8784 3: with a PRF whose output is as long as its key, {@code SK_d = prf(PPK, SK_d' | 0x01)},
     * and likewise SK_pi and SK_pr; SK_e and SK_a are unchanged.
     */
    @Test
    public void mixesThePpkAsTheRfcSaysTest() throws Exception {
        final IkeKeys keys = IkeKeys.derive(SUITE, Bytes.random(32), Bytes.random(32), Bytes.random(32), 1L, 2L);
        final byte[] ppk = Bytes.random(32);
        final IkeKeys mixed = keys.withPpk(PrfAlgorithm.HMAC_SHA2_256, ppk);
        assertArrayEquals(hmac(ppk, keys.skD()), mixed.skD());
        assertArrayEquals(hmac(ppk, keys.skPi()), mixed.skPi());
        assertArrayEquals(hmac(ppk, keys.skPr()), mixed.skPr());
        assertSame(keys.inbound(), mixed.inbound());
        assertSame(keys.outbound(), mixed.outbound());
    }

    @Test
    public void recognizesThePpkIdentifierTest() {
        final byte[] id = "foobar".getBytes(StandardCharsets.US_ASCII);
        assertTrue(IkeAuthExchange.namesPpk(concat(new byte[] {2}, id), "foobar"), "PPK_ID_FIXED");
        assertTrue(IkeAuthExchange.namesPpk(concat(new byte[] {1}, id), "foobar"), "PPK_ID_OPAQUE");
        assertTrue(IkeAuthExchange.namesPpk(id, "foobar"), "the identifier alone");
        assertFalse(IkeAuthExchange.namesPpk(concat(new byte[] {3}, id), "foobar"));
        assertFalse(IkeAuthExchange.namesPpk(concat(new byte[] {2}, id), "foobaz"));
        assertFalse(IkeAuthExchange.namesPpk(new byte[0], "foobar"));
    }

    private static byte[] hmac(
            final byte[] key,
            final byte[] value) throws Exception {
        final Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));

        return mac.doFinal(concat(value, new byte[] {1}));
    }

}
