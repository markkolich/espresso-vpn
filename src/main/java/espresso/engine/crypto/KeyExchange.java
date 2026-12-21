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

import com.google.common.collect.ImmutableMap;
import com.google.common.collect.ImmutableSet;

import javax.crypto.KeyAgreement;
import javax.crypto.interfaces.DHPublicKey;
import javax.crypto.spec.DHParameterSpec;
import javax.crypto.spec.DHPublicKeySpec;
import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.XECPublicKey;
import java.security.spec.ECFieldFp;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.EllipticCurve;
import java.security.spec.NamedParameterSpec;
import java.security.spec.XECPublicKeySpec;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static com.google.common.primitives.Bytes.concat;

/**
 * One ephemeral Diffie-Hellman key exchange (transform type 4) for one IKE or Child SA: our key
 * pair, its public value as sent in a KE payload, and the shared secret {@code g^ir}.
 *
 * <p>Supported groups: 14 (2048-bit MODP, RFC 3526: public value and shared secret are 256 byte
 * big-endian integers), 19, 20, 21 (NIST ECP, RFC 5903: public value {@code x | y}, shared secret
 * {@code x}) and 31 (Curve25519, RFC 8031: 32 byte little-endian u-coordinates). Group 14 is what
 * iOS offers first, and uses for PFS rekeys, when its VPN is configured by hand.
 */
public final class KeyExchange {

    public static final int MODP_2048 = 14;
    public static final int ECP_256 = 19;
    public static final int ECP_384 = 20;
    public static final int ECP_521 = 21;
    public static final int CURVE25519 = 31;

    private static final int X25519_LENGTH = 32;
    private static final int MODP_2048_LENGTH = 256;

    /**
     * The RFC 3526 2048-bit MODP prime: 2^2048 - 2^1984 - 1 + 2^64 * (floor(2^1918 * pi) + 124476).
     * {@code CryptoTest} recomputes it from that formula.
     */
    public static final BigInteger MODP_2048_PRIME = new BigInteger(
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
            + "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
            + "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
            + "83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
            + "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
            + "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16);

    private static final BigInteger MODP_GENERATOR = BigInteger.TWO;

    private static final BigInteger X25519_PRIME = BigInteger.TWO.pow(255).subtract(BigInteger.valueOf(19));

    /**
     * The u-coordinates, mod p, of Curve25519's points of small order (RFC 7748 7, the list
     * libsodium refuses): 0, 1, the two of order 8, and p - 1. A shared secret with any of them is
     * all zeros, so they're refused before any key is generated. {@code KeyExchangeTest} checks each is
     * one the JDK's own X25519 refuses as small order.
     */
    /* package */ static final Set<BigInteger> X25519_SMALL_ORDER = ImmutableSet.of(
            BigInteger.ZERO,
            BigInteger.ONE,
            littleEndianHex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
            littleEndianHex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
            X25519_PRIME.subtract(BigInteger.ONE));

    /**
     * Each supported NIST curve's parameters, for checking a peer's point without a key pair.
     */
    private static final Map<Integer, ECParameterSpec> CURVES = ImmutableMap.of(
            ECP_256, curveParameters("secp256r1"),
            ECP_384, curveParameters("secp384r1"),
            ECP_521, curveParameters("secp521r1"));

    private final int group_;
    private final KeyPair keyPair_;
    private final int coordinateLength_;

    private KeyExchange(
            final int group,
            final KeyPair keyPair,
            final int coordinateLength) {
        group_ = group;
        keyPair_ = keyPair;
        coordinateLength_ = coordinateLength;
    }

    public static boolean isSupported(
            final int group) {
        return curveName(group).isPresent() || group == CURVE25519 || group == MODP_2048;
    }

    /**
     * Whether {@code value} could be a peer's public value for {@code group}: the right length, in
     * range (RFC 6989 for MODP), on the curve, and not of small order. Cheap, and needs no key
     * pair, so an IKE_SA_INIT with a bad value is refused before the responder does any
     * Diffie-Hellman work for it. {@link #computeSharedSecret} checks again.
     */
    public static boolean isValidPublicValue(
            final int group,
            final byte[] value) {
        if (group == CURVE25519) {
            if (value.length != X25519_LENGTH) {
                return false;
            }

            // Whether or not the top bit is masked (RFC 7748 5), u must not be of small order.
            final BigInteger u = fromLittleEndian(value);
            final BigInteger masked = u.clearBit(255);
            return !X25519_SMALL_ORDER.contains(u.mod(X25519_PRIME))
                    && !X25519_SMALL_ORDER.contains(masked.mod(X25519_PRIME));
        }

        if (group == MODP_2048) {
            final BigInteger y = new BigInteger(1, value);
            return value.length == MODP_2048_LENGTH && y.compareTo(BigInteger.ONE) > 0
                    && y.compareTo(MODP_2048_PRIME.subtract(BigInteger.ONE)) < 0;
        }

        final ECParameterSpec params = CURVES.get(group);
        if (params == null) {
            return false;
        }

        final int coordinateLength = (params.getCurve().getField().getFieldSize() + 7) / 8;
        if (value.length != 2 * coordinateLength) {
            return false;
        }

        try {
            checkOnCurve(params.getCurve(), new BigInteger(1, Arrays.copyOfRange(value, 0, coordinateLength)),
                    new BigInteger(1, Arrays.copyOfRange(value, coordinateLength, value.length)));
            return true;
        } catch (final CryptoException e) {
            return false;
        }
    }

    /**
     * Generates a fresh key pair for {@code group}.
     *
     * @throws IllegalArgumentException if the group is not {@link #isSupported supported}
     */
    public static KeyExchange generate(
            final int group) {
        try {
            if (group == CURVE25519) {
                final KeyPairGenerator generator = KeyPairGenerator.getInstance("X25519");
                return new KeyExchange(group, generator.generateKeyPair(), X25519_LENGTH);
            }

            if (group == MODP_2048) {
                final KeyPairGenerator generator = KeyPairGenerator.getInstance("DH");
                generator.initialize(new DHParameterSpec(MODP_2048_PRIME, MODP_GENERATOR));
                return new KeyExchange(group, generator.generateKeyPair(), MODP_2048_LENGTH);
            }

            final String curve = curveName(group)
                    .orElseThrow(() -> new IllegalArgumentException("Unsupported DH group " + group));
            final KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec(curve));
            final KeyPair keyPair = generator.generateKeyPair();
            final int fieldBits = ((ECPublicKey) keyPair.getPublic()).getParams().getCurve().getField().getFieldSize();
            return new KeyExchange(group, keyPair, (fieldBits + 7) / 8);
        } catch (final GeneralSecurityException e) {
            throw new IllegalStateException("DH group " + group + " is unavailable", e);
        }
    }

    public int getGroup() {
        return group_;
    }

    /**
     * Our public value, encoded for the KE payload.
     */
    public byte[] getPublicValue() {
        if (group_ == CURVE25519) {
            return littleEndian(((XECPublicKey) keyPair_.getPublic()).getU(), X25519_LENGTH);
        }

        if (group_ == MODP_2048) {
            return Bytes.unsignedFixed(((DHPublicKey) keyPair_.getPublic()).getY(), MODP_2048_LENGTH);
        }

        final ECPoint w = ((ECPublicKey) keyPair_.getPublic()).getW();
        return concat(
                Bytes.unsignedFixed(w.getAffineX(), coordinateLength_),
                Bytes.unsignedFixed(w.getAffineY(), coordinateLength_));
    }

    /**
     * Computes the shared secret {@code g^ir} from the peer's KE payload data.
     *
     * @throws CryptoException if the peer's value is malformed, not on the curve, or degenerate
     */
    public byte[] computeSharedSecret(
            final byte[] peerPublicValue) {
        try {
            if (group_ == CURVE25519) {
                if (peerPublicValue.length != X25519_LENGTH) {
                    throw new CryptoException("Curve25519 public value must be 32 bytes");
                }

                final BigInteger u = fromLittleEndian(peerPublicValue);
                final KeyFactory factory = KeyFactory.getInstance("XDH");
                final XECPublicKeySpec spec = new XECPublicKeySpec(NamedParameterSpec.X25519, u);
                final KeyAgreement agreement = KeyAgreement.getInstance("XDH");
                agreement.init(keyPair_.getPrivate());
                agreement.doPhase(factory.generatePublic(spec), true);
                final byte[] secret = agreement.generateSecret();
                if (Arrays.equals(secret, new byte[X25519_LENGTH])) {
                    throw new CryptoException("Curve25519 shared secret is all zeros");
                }

                return secret;
            }

            if (group_ == MODP_2048) {
                return modpSharedSecret(peerPublicValue);
            }

            if (peerPublicValue.length != 2 * coordinateLength_) {
                throw new CryptoException("ECP public value must be " + 2 * coordinateLength_ + " bytes");
            }

            final BigInteger x = new BigInteger(1, Arrays.copyOfRange(peerPublicValue, 0, coordinateLength_));
            final BigInteger y = new BigInteger(1, Arrays.copyOfRange(peerPublicValue, coordinateLength_,
                    peerPublicValue.length));
            final ECParameterSpec params = ((ECPublicKey) keyPair_.getPublic()).getParams();
            checkOnCurve(params.getCurve(), x, y);

            final KeyFactory factory = KeyFactory.getInstance("EC");
            final ECPublicKeySpec spec = new ECPublicKeySpec(new ECPoint(x, y), params);
            final KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
            agreement.init(keyPair_.getPrivate());
            agreement.doPhase(factory.generatePublic(spec), true);
            return Bytes.unsignedFixed(new BigInteger(1, agreement.generateSecret()), coordinateLength_);
        } catch (final GeneralSecurityException | IllegalArgumentException e) {
            throw new CryptoException("Invalid peer public value for DH group " + group_, e);
        }
    }

    private static ECParameterSpec curveParameters(
            final String curve) {
        try {
            final AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
            parameters.init(new ECGenParameterSpec(curve));
            return parameters.getParameterSpec(ECParameterSpec.class);
        } catch (final GeneralSecurityException e) {
            throw new IllegalStateException("Curve " + curve + " is unavailable", e);
        }
    }

    private static Optional<String> curveName(
            final int group) {
        return switch (group) {
            case ECP_256 -> Optional.of("secp256r1");
            case ECP_384 -> Optional.of("secp384r1");
            case ECP_521 -> Optional.of("secp521r1");
            default -> Optional.empty();
        };
    }

    private byte[] modpSharedSecret(
            final byte[] peerPublicValue) throws GeneralSecurityException {
        if (peerPublicValue.length != MODP_2048_LENGTH) {
            throw new CryptoException("MODP-2048 public value must be " + MODP_2048_LENGTH + " bytes");
        }

        // RFC 6989: reject the degenerate values 0, 1 and p - 1 (and anything >= p).
        final BigInteger y = new BigInteger(1, peerPublicValue);
        if (y.compareTo(BigInteger.ONE) <= 0 || y.compareTo(MODP_2048_PRIME.subtract(BigInteger.ONE)) >= 0) {
            throw new CryptoException("MODP-2048 public value out of range");
        }

        final KeyFactory factory = KeyFactory.getInstance("DH");
        final KeyAgreement agreement = KeyAgreement.getInstance("DH");
        agreement.init(keyPair_.getPrivate());
        agreement.doPhase(factory.generatePublic(new DHPublicKeySpec(y, MODP_2048_PRIME, MODP_GENERATOR)), true);

        return Bytes.unsignedFixed(new BigInteger(1, agreement.generateSecret()), MODP_2048_LENGTH);
    }

    /**
     * Rejects points not on the curve (y^2 = x^3 + ax + b mod p), which would otherwise leak
     * bits of our private key in an invalid-curve attack.
     */
    private static void checkOnCurve(
            final EllipticCurve curve,
            final BigInteger x,
            final BigInteger y) {
        final BigInteger p = ((ECFieldFp) curve.getField()).getP();
        if (x.signum() < 0 || x.compareTo(p) >= 0 || y.signum() < 0 || y.compareTo(p) >= 0) {
            throw new CryptoException("ECP coordinate out of range");
        }

        final BigInteger left = y.multiply(y).mod(p);
        final BigInteger ax = curve.getA().multiply(x);
        final BigInteger right = x.pow(3).add(ax).add(curve.getB()).mod(p);
        if (!left.equals(right)) {
            throw new CryptoException("ECP point is not on the curve");
        }
    }

    private static byte[] littleEndian(
            final BigInteger value,
            final int length) {
        final byte[] bigEndian = Bytes.unsignedFixed(value, length);
        final byte[] out = new byte[length];
        for (int i = 0; i < length; i++) {
            out[i] = bigEndian[length - 1 - i];
        }

        return out;
    }

    private static BigInteger littleEndianHex(
            final String hex) {
        return fromLittleEndian(HexFormat.of().parseHex(hex));
    }

    private static BigInteger fromLittleEndian(
            final byte[] bytes) {
        final byte[] bigEndian = new byte[bytes.length];
        for (int i = 0; i < bytes.length; i++) {
            bigEndian[i] = bytes[bytes.length - 1 - i];
        }

        return new BigInteger(1, bigEndian);
    }

}
