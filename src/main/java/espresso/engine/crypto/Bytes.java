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

import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Small byte array helpers shared by the IKE, ESP and network code.
 */
public final class Bytes {

    private static final SecureRandom RANDOM = new SecureRandom();

    private Bytes() {
    }

    public static byte[] concat(
            final byte[]... parts) {
        int length = 0;
        for (final byte[] part : parts) {
            length += part.length;
        }

        final byte[] out = new byte[length];
        int offset = 0;
        for (final byte[] part : parts) {
            System.arraycopy(part, 0, out, offset, part.length);
            offset += part.length;
        }

        return out;
    }

    public static byte[] slice(
            final byte[] bytes,
            final int offset,
            final int length) {
        return Arrays.copyOfRange(bytes, offset, offset + length);
    }

    /**
     * Compares two arrays in time that depends only on their lengths, for MACs and AUTH values.
     */
    public static boolean constantTimeEquals(
            final byte[] a,
            final byte[] b) {
        return MessageDigest.isEqual(a, b);
    }

    public static byte[] random(
            final int length) {
        final byte[] out = new byte[length];
        RANDOM.nextBytes(out);

        return out;
    }

    public static long randomLong() {
        return RANDOM.nextLong();
    }

    public static int randomInt() {
        return RANDOM.nextInt();
    }

    /**
     * The unsigned big-endian encoding of {@code value}, left padded with zeros to {@code length}.
     */
    public static byte[] unsignedFixed(
            final BigInteger value,
            final int length) {
        final byte[] raw = value.toByteArray();
        if (raw.length == length) {
            return raw;
        }

        final byte[] out = new byte[length];
        if (raw.length > length) {
            // A leading zero sign byte, or a value that does not fit.
            final int extra = raw.length - length;
            for (int i = 0; i < extra; i++) {
                if (raw[i] != 0) {
                    throw new IllegalArgumentException("Value does not fit in " + length + " bytes");
                }
            }

            System.arraycopy(raw, extra, out, 0, length);
        } else {
            System.arraycopy(raw, 0, out, length - raw.length, raw.length);
        }

        return out;
    }

    public static byte[] longToBytes(
            final long value) {
        final byte[] out = new byte[Long.BYTES];
        for (int i = Long.BYTES - 1; i >= 0; i--) {
            out[i] = (byte) (value >>> (8 * (Long.BYTES - 1 - i)));
        }

        return out;
    }

    public static byte[] intToBytes(
            final int value) {
        return new byte[] {(byte) (value >>> 24), (byte) (value >>> 16), (byte) (value >>> 8), (byte) value};
    }

    public static String toHex(
            final byte[] bytes) {
        final StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (final byte b : bytes) {
            sb.append(Character.forDigit((b >>> 4) & 0x0F, 16)).append(Character.forDigit(b & 0x0F, 16));
        }

        return sb.toString();
    }

    public static byte[] fromHex(
            final String hex) {
        final String clean = hex.replaceAll("\\s", "");
        if (clean.length() % 2 != 0) {
            throw new IllegalArgumentException("Odd length hex string");
        }

        final byte[] out = new byte[clean.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(clean.substring(2 * i, 2 * i + 2), 16);
        }

        return out;
    }

}
