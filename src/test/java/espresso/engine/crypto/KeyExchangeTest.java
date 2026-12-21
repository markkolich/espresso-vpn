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

package espresso.engine.crypto;

import org.junit.jupiter.api.Test;

import javax.crypto.KeyAgreement;
import java.math.BigInteger;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.NamedParameterSpec;
import java.security.spec.XECPublicKeySpec;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class KeyExchangeTest {

    private static final BigInteger X25519_PRIME = BigInteger.TWO.pow(255).subtract(BigInteger.valueOf(19));

    @Test
    public void realPublicValuesAreValidTest() {
        for (final int group : new int[] {KeyExchange.MODP_2048, KeyExchange.ECP_256, KeyExchange.ECP_384,
                KeyExchange.ECP_521, KeyExchange.CURVE25519}) {
            final byte[] value = KeyExchange.generate(group).getPublicValue();
            assertTrue(KeyExchange.isValidPublicValue(group, value), "group " + group);
        }
    }

    @Test
    public void wrongLengthsAndUnknownGroupsAreInvalidTest() {
        for (final int group : new int[] {KeyExchange.MODP_2048, KeyExchange.ECP_256, KeyExchange.CURVE25519}) {
            final byte[] value = KeyExchange.generate(group).getPublicValue();
            assertFalse(KeyExchange.isValidPublicValue(group, Arrays.copyOf(value, value.length - 1)));
            assertFalse(KeyExchange.isValidPublicValue(group, Arrays.copyOf(value, value.length + 1)));
        }

        assertFalse(KeyExchange.isValidPublicValue(2, new byte[128]), "MODP-1024 isn't supported");
    }

    @Test
    public void degenerateModpValuesAreInvalidTest() {
        final BigInteger p = KeyExchange.MODP_2048_PRIME;
        for (final BigInteger y : new BigInteger[] {BigInteger.ZERO, BigInteger.ONE, p.subtract(BigInteger.ONE), p,
                p.add(BigInteger.ONE)}) {
            assertFalse(KeyExchange.isValidPublicValue(KeyExchange.MODP_2048, Bytes.unsignedFixed(y, 256)), "y " + y);
        }

        assertTrue(KeyExchange.isValidPublicValue(KeyExchange.MODP_2048, Bytes.unsignedFixed(BigInteger.TWO, 256)));
    }

    @Test
    public void pointsOffTheCurveAreInvalidTest() {
        final byte[] value = KeyExchange.generate(KeyExchange.ECP_256).getPublicValue();
        final byte[] offCurve = value.clone();
        offCurve[offCurve.length - 1] ^= 1;
        assertFalse(KeyExchange.isValidPublicValue(KeyExchange.ECP_256, offCurve));
        assertFalse(KeyExchange.isValidPublicValue(KeyExchange.ECP_256, new byte[64]), "the point at (0, 0)");
    }

    /**
     * Each value on the small-order list is one the JDK's own X25519 refuses as small order, so the
     * list is right, and each is refused before any key is generated: as given, with its top bit
     * set (which RFC 7748 says to ignore), and as the same u plus p.
     */
    @Test
    public void smallOrderX25519ValuesAreInvalidTest() throws Exception {
        for (final BigInteger u : KeyExchange.X25519_SMALL_ORDER) {
            assertThrows(InvalidKeyException.class, () -> agree(u), "u " + u);
            assertFalse(KeyExchange.isValidPublicValue(KeyExchange.CURVE25519, littleEndian(u)), "u " + u);
            final byte[] topBit = littleEndian(u);
            topBit[31] |= (byte) 0x80;
            assertFalse(KeyExchange.isValidPublicValue(KeyExchange.CURVE25519, topBit), "u " + u + " | 2^255");
            final BigInteger plusP = u.add(X25519_PRIME);

            if (plusP.bitLength() <= 255) {
                assertFalse(KeyExchange.isValidPublicValue(KeyExchange.CURVE25519, littleEndian(plusP)), "u + p");
            }
        }

        assertTrue(KeyExchange.isValidPublicValue(KeyExchange.CURVE25519, littleEndian(BigInteger.valueOf(9))),
                "the base point");
    }

    private static void agree(
            final BigInteger u) throws Exception {
        final KeyAgreement agreement = KeyAgreement.getInstance("XDH");
        final KeyPair ours = KeyPairGenerator.getInstance("X25519").generateKeyPair();
        agreement.init(ours.getPrivate());
        agreement.doPhase(KeyFactory.getInstance("XDH").generatePublic(
                new XECPublicKeySpec(NamedParameterSpec.X25519, u)), true);
        agreement.generateSecret();
    }

    private static byte[] littleEndian(
            final BigInteger value) {
        final byte[] bigEndian = Bytes.unsignedFixed(value, 32);
        final byte[] little = new byte[32];
        for (int i = 0; i < 32; i++) {
            little[i] = bigEndian[31 - i];
        }

        return little;
    }

}
