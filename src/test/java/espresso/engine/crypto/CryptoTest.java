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

package espresso.engine.crypto;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;

import static com.google.common.primitives.Bytes.concat;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class CryptoTest {

    /**
     * RFC 4231 test case 2.
     */
    @Test
    public void prfMatchesRfc4231Test() {
        final byte[] mac = PrfAlgorithm.HMAC_SHA2_256.apply("Jefe".getBytes(StandardCharsets.US_ASCII),
                "what do ya want ".getBytes(StandardCharsets.US_ASCII),
                "for nothing?".getBytes(StandardCharsets.US_ASCII));

        assertEquals("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", HexFormat.of().formatHex(mac));
    }

    @Test
    public void prfVerifyIsExactTest() {
        final byte[] key = Bytes.random(32);
        final byte[] mac = PrfAlgorithm.HMAC_SHA2_256.apply(key, new byte[] {1, 2, 3});
        assertTrue(PrfAlgorithm.HMAC_SHA2_256.verify(mac, key, new byte[] {1, 2, 3}));
        mac[0] ^= 1;
        assertFalse(PrfAlgorithm.HMAC_SHA2_256.verify(mac, key, new byte[] {1, 2, 3}));
    }

    /**
     * prf+ is T1 | T2 | ..., T1 = prf(K, S | 0x01), Tn = prf(K, Tn-1 | S | n).
     */
    @Test
    public void prfPlusChainsBlocksTest() {
        final PrfAlgorithm prf = PrfAlgorithm.HMAC_SHA2_256;
        final byte[] key = Bytes.random(32);
        final byte[] seed = Bytes.random(40);

        final byte[] t1 = prf.apply(key, seed, new byte[] {1});
        final byte[] t2 = prf.apply(key, t1, seed, new byte[] {2});
        final byte[] t3 = prf.apply(key, t2, seed, new byte[] {3});

        assertArrayEquals(Bytes.slice(concat(t1, t2, t3), 0, 70), prf.plus(key, seed, 70));
    }

    @ParameterizedTest
    @ValueSource(ints = {KeyExchange.MODP_2048, KeyExchange.ECP_256, KeyExchange.ECP_384, KeyExchange.ECP_521,
        KeyExchange.CURVE25519})
    public void keyExchangeAgreesTest(
            final int group) {
        final KeyExchange alice = KeyExchange.generate(group);
        final KeyExchange bob = KeyExchange.generate(group);

        assertArrayEquals(alice.computeSharedSecret(bob.getPublicValue()),
                bob.computeSharedSecret(alice.getPublicValue()));
    }

    @Test
    public void ecpRejectsPointNotOnCurveTest() {
        final KeyExchange alice = KeyExchange.generate(KeyExchange.ECP_256);
        final byte[] bad = KeyExchange.generate(KeyExchange.ECP_256).getPublicValue();
        bad[bad.length - 1] ^= 1;

        assertThrows(CryptoException.class, () -> alice.computeSharedSecret(bad));
    }

    /**
     * RFC 3526 defines the prime as 2^2048 - 2^1984 - 1 + 2^64 * (floor(2^1918 * pi) + 124476); this
     * recomputes pi (Machin's formula, in fixed point) to check the hex constant.
     */
    @Test
    public void modp2048PrimeMatchesRfc3526FormulaTest() {
        final int guard = 64;
        final BigInteger scale = BigInteger.ONE.shiftLeft(1918 + guard);
        final BigInteger arctanFifth = arctanInverse(5, scale).multiply(BigInteger.valueOf(16));
        final BigInteger arctan239th = arctanInverse(239, scale).multiply(BigInteger.valueOf(4));
        final BigInteger pi = arctanFifth.subtract(arctan239th);
        final BigInteger floorPi = pi.shiftRight(guard).add(BigInteger.valueOf(124476));
        final BigInteger shifted = BigInteger.TWO.pow(64).multiply(floorPi);
        final BigInteger prime = BigInteger.TWO.pow(2048)
                .subtract(BigInteger.TWO.pow(1984))
                .subtract(BigInteger.ONE)
                .add(shifted);

        assertEquals(prime, KeyExchange.MODP_2048_PRIME);
    }

    @Test
    public void modpRejectsDegenerateValuesTest() {
        final KeyExchange alice = KeyExchange.generate(KeyExchange.MODP_2048);
        final byte[] one = Bytes.unsignedFixed(BigInteger.ONE, 256);
        final byte[] pMinusOne = Bytes.unsignedFixed(KeyExchange.MODP_2048_PRIME.subtract(BigInteger.ONE), 256);

        assertEquals(256, alice.getPublicValue().length);
        assertThrows(CryptoException.class, () -> alice.computeSharedSecret(one));
        assertThrows(CryptoException.class, () -> alice.computeSharedSecret(pMinusOne));
        assertThrows(CryptoException.class, () -> alice.computeSharedSecret(new byte[255]));
    }

    @Test
    public void ecpRejectsWrongLengthTest() {
        final KeyExchange alice = KeyExchange.generate(KeyExchange.ECP_256);

        assertThrows(CryptoException.class, () -> alice.computeSharedSecret(new byte[63]));
    }

    /**
     * A regression test: strongSwan sends IKE SK payloads under AES-GCM with no padding, so the
     * ciphertext length is not a multiple of 4. Those must decrypt.
     */
    @ParameterizedTest
    @ValueSource(strings = {"AES_GCM_16", "CHACHA20_POLY1305"})
    public void aeadOpensUnpaddedCiphertextTest(
            final String algorithm) {
        final EncryptionAlgorithm encryption = EncryptionAlgorithm.valueOf(algorithm);
        final byte[] key = Bytes.random(encryption.keyMaterialLength(256));
        final PacketCipher sender = PacketCipher.create(encryption, 256, key, IntegrityAlgorithm.NONE, new byte[0]);
        final PacketCipher receiver = PacketCipher.create(encryption, 256, key, IntegrityAlgorithm.NONE, new byte[0]);
        final byte[] plaintext = Bytes.random(237);

        final byte[] sealed = sender.seal(new byte[0], Bytes.random(8), plaintext);

        assertArrayEquals(plaintext, receiver.open(new byte[0], sealed));
    }

    @ParameterizedTest
    @ValueSource(strings = {"AES_GCM_16", "CHACHA20_POLY1305", "AES_CBC"})
    public void packetCipherRoundTripsAndDetectsTamperingTest(
            final String algorithm) {
        final EncryptionAlgorithm encryption = EncryptionAlgorithm.valueOf(algorithm);
        final IntegrityAlgorithm integrity = encryption.isAead()
                ? IntegrityAlgorithm.NONE : IntegrityAlgorithm.HMAC_SHA2_256_128;
        final byte[] key = Bytes.random(encryption.keyMaterialLength(256));
        final byte[] integrityKey = Bytes.random(integrity.getKeyLength());
        final PacketCipher sender = PacketCipher.create(encryption, 256, key, integrity, integrityKey);
        final PacketCipher receiver = PacketCipher.create(encryption, 256, key, integrity, integrityKey);

        final byte[] associatedData = {9, 8, 7, 6};
        final byte[] plaintext = new byte[encryption.getAlignment() * 5];
        final byte[] sealed = sender.seal(associatedData, Bytes.random(sender.getIvLength()), plaintext);
        assertEquals(plaintext.length + sender.getOverhead(), sealed.length);
        assertArrayEquals(plaintext, receiver.open(associatedData, sealed));

        final byte[] tampered = sealed.clone();
        tampered[sender.getIvLength()] ^= 1;
        assertThrows(CryptoException.class, () -> receiver.open(associatedData, tampered));
        assertThrows(CryptoException.class, () -> receiver.open(new byte[] {9, 8, 7, 5}, sealed));
    }

    private static BigInteger arctanInverse(
            final int x,
            final BigInteger scale) {
        final BigInteger x2 = BigInteger.valueOf((long) x * x);
        BigInteger term = scale.divide(BigInteger.valueOf(x));
        BigInteger total = term;
        boolean subtract = true;
        for (int n = 1; term.signum() != 0; n++) {
            term = term.divide(x2);
            final BigInteger next = term.divide(BigInteger.valueOf(2L * n + 1));
            total = subtract ? total.subtract(next) : total.add(next);
            subtract = !subtract;
        }

        return total;
    }

}
