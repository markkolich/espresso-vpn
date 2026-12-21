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

import com.kolich.security.sign.HmacSigner;

import java.io.ByteArrayOutputStream;
import java.util.Arrays;
import java.util.Optional;

import static com.google.common.primitives.Bytes.concat;

/**
 * IKEv2 pseudorandom functions (transform type 2), and {@code prf+} (RFC 7296 section 2.13).
 *
 * <p>The HMAC itself, and the constant-time comparison in {@link #verify}, come from
 * kolich-security's {@link HmacSigner}. It offers SHA-256 and SHA-512, which is why
 * PRF_HMAC_SHA2_384 is not supported.
 */
public enum PrfAlgorithm {

    HMAC_SHA2_256(5, HmacSigner.Algorithm.HMAC_SHA256, 32),
    HMAC_SHA2_512(7, HmacSigner.Algorithm.HMAC_SHA512, 64);

    /**
     * {@code prf+} counts its iterations in a single octet.
     */
    private static final int MAX_PRF_PLUS_ITERATIONS = 255;

    private final int id_;
    private final HmacSigner.Algorithm hmac_;
    private final int outputLength_;

    PrfAlgorithm(
            final int id,
            final HmacSigner.Algorithm hmac,
            final int outputLength) {
        id_ = id;
        hmac_ = hmac;
        outputLength_ = outputLength;
    }

    public int getId() {
        return id_;
    }

    /**
     * The output length, which is also the preferred key length for SK_d, SK_pi and SK_pr.
     */
    public int getOutputLength() {
        return outputLength_;
    }

    public static Optional<PrfAlgorithm> of(
            final int id) {
        return Arrays.stream(values())
                .filter(prf -> prf.id_ == id)
                .findFirst();
    }

    /**
     * Returns {@code prf(key, data[0] | data[1] | ...)}.
     */
    public byte[] apply(
            final byte[] key,
            final byte[]... data) {
        return signer(key, data).signToBytes();
    }

    /**
     * Checks, in constant time, that {@code expected} equals {@code prf(key, data...)}.
     */
    public boolean verify(
            final byte[] expected,
            final byte[] key,
            final byte[]... data) {
        return signer(key, data).verify(expected);
    }

    /**
     * Returns the first {@code length} bytes of
     * {@code prf+(K, S) = T1 | T2 | ...}, where {@code T1 = prf(K, S | 0x01)} and
     * {@code Tn = prf(K, Tn-1 | S | n)}.
     */
    public byte[] plus(
            final byte[] key,
            final byte[] seed,
            final int length) {
        final ByteArrayOutputStream out = new ByteArrayOutputStream(length + outputLength_);
        byte[] previous = new byte[0];
        int counter = 1;
        while (out.size() < length) {
            if (counter > MAX_PRF_PLUS_ITERATIONS) {
                throw new IllegalArgumentException("prf+ cannot produce " + length + " bytes");
            }

            previous = apply(key, previous, seed, new byte[] {(byte) counter});
            out.writeBytes(previous);
            counter++;
        }

        return Arrays.copyOf(out.toByteArray(), length);
    }

    private HmacSigner signer(
            final byte[] key,
            final byte[]... data) {
        return new HmacSigner.Builder()
                .setAlgorithm(hmac_)
                .setSecret(key)
                .setMessage(concat(data))
                .build();
    }

}
