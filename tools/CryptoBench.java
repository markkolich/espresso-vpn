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

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;

/**
 * Measures, on this machine's JVM, how fast each cipher Espresso supports encrypts and decrypts
 * full-size VPN packets, the way Espresso uses them (re-initialized per packet). Use it to choose
 * {@code espresso.profile.encryption} on a server without AES instructions, such as many ARM boards:
 *
 * <pre>
 *   /opt/espresso/java/latest/bin/java tools/CryptoBench.java
 * </pre>
 *
 * <p>Each line is the throughput of one direction (encrypt, or decrypt and verify), which is about
 * the most a single Espresso tunnel can carry in that direction on one core.
 */
public final class CryptoBench {

    private static final int PACKET = 1400;
    private static final long WARMUP_MILLIS = 3_000L;
    private static final long MEASURE_MILLIS = 4_000L;

    private CryptoBench() {
    }

    @FunctionalInterface
    private interface Op {

        void run(
                long n) throws Exception;

    }

    public static void main(
            final String... args) throws Exception {
        final SecureRandom random = new SecureRandom();
        final byte[] key = new byte[32];
        final byte[] salt = new byte[4];
        final byte[] macKey = new byte[32];
        random.nextBytes(key);
        random.nextBytes(salt);
        random.nextBytes(macKey);
        final byte[] aad = new byte[8];
        final byte[] plain = new byte[PACKET];
        final byte[] out = new byte[PACKET + 64];
        final byte[] back = new byte[PACKET + 64];
        final byte[] nonce = new byte[12];
        System.arraycopy(salt, 0, nonce, 0, 4);

        System.out.println(System.getProperty("java.vm.name") + " " + System.getProperty("java.runtime.version")
                + " on " + System.getProperty("os.arch") + ", " + PACKET + " byte packets");

        final SecretKeySpec aesKey = new SecretKeySpec(key, "AES");
        final Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
        final Cipher gcmDec = Cipher.getInstance("AES/GCM/NoPadding");
        bench("AES-256-GCM        encrypt", n -> {
            nonce[11] = (byte) n;
            nonce[10] = (byte) (n >>> 8);
            nonce[9] = (byte) (n >>> 16);
            gcm.init(Cipher.ENCRYPT_MODE, aesKey, new GCMParameterSpec(128, nonce));
            gcm.updateAAD(aad);
            gcm.doFinal(plain, 0, PACKET, out, 0);
        });
        gcm.init(Cipher.ENCRYPT_MODE, aesKey, new GCMParameterSpec(128, new byte[12]));
        gcm.updateAAD(aad);
        final int gcmLength = gcm.doFinal(plain, 0, PACKET, out, 0);
        final byte[] gcmSealed = out.clone();
        bench("AES-256-GCM        decrypt", n -> {
            gcmDec.init(Cipher.DECRYPT_MODE, aesKey, new GCMParameterSpec(128, new byte[12]));
            gcmDec.updateAAD(aad);
            gcmDec.doFinal(gcmSealed, 0, gcmLength, back, 0);
        });

        final SecretKeySpec chachaKey = new SecretKeySpec(key, "ChaCha20");
        final Cipher chacha = Cipher.getInstance("ChaCha20-Poly1305");
        final Cipher chachaDec = Cipher.getInstance("ChaCha20-Poly1305");
        bench("ChaCha20-Poly1305  encrypt", n -> {
            nonce[11] = (byte) n;
            nonce[10] = (byte) (n >>> 8);
            nonce[9] = (byte) (n >>> 16);
            nonce[8] = (byte) (n >>> 24);
            chacha.init(Cipher.ENCRYPT_MODE, chachaKey, new IvParameterSpec(nonce));
            chacha.updateAAD(aad);
            chacha.doFinal(plain, 0, PACKET, out, 0);
        });
        chacha.init(Cipher.ENCRYPT_MODE, chachaKey, new IvParameterSpec(new byte[12]));
        chacha.updateAAD(aad);
        final int chachaLength = chacha.doFinal(plain, 0, PACKET, out, 0);
        final byte[] chachaSealed = out.clone();
        bench("ChaCha20-Poly1305  decrypt", n -> {
            chachaDec.init(Cipher.DECRYPT_MODE, chachaKey, new IvParameterSpec(new byte[12]));
            chachaDec.updateAAD(aad);
            chachaDec.doFinal(chachaSealed, 0, chachaLength, back, 0);
        });

        final Cipher cbc = Cipher.getInstance("AES/CBC/NoPadding");
        final Mac hmac = Mac.getInstance("HmacSHA256");
        hmac.init(new SecretKeySpec(macKey, "HmacSHA256"));
        final byte[] iv = new byte[16];
        final int cbcLength = PACKET / 16 * 16;
        bench("AES-256-CBC+SHA256 encrypt", n -> {
            iv[15] = (byte) n;
            cbc.init(Cipher.ENCRYPT_MODE, aesKey, new IvParameterSpec(iv));
            cbc.doFinal(plain, 0, cbcLength, out, 0);
            hmac.update(aad);
            hmac.update(out, 0, cbcLength);
            hmac.doFinal();
        });
    }

    private static void bench(
            final String name,
            final Op op) throws Exception {
        long n = 0;
        final long warmupEnd = System.currentTimeMillis() + WARMUP_MILLIS;
        while (System.currentTimeMillis() < warmupEnd) {
            op.run(n++);
        }
        final long start = System.nanoTime();
        final long end = start + MEASURE_MILLIS * 1_000_000L;
        long packets = 0;
        while (System.nanoTime() < end) {
            op.run(n++);
            packets++;
        }
        final double seconds = (System.nanoTime() - start) / 1e9;
        System.out.printf("%s  %8.1f Mbit/s  (%,.0f packets/s)%n", name, packets * PACKET * 8 / seconds / 1e6,
                packets / seconds);
    }

}
