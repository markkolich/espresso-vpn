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

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.ShortBufferException;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Arrays;

/**
 * Authenticated encryption for one direction of one SA: the IKE SK payload (RFC 7296 3.14,
 * RFC 5282) or ESP (RFC 4303, RFC 4106, RFC 7634), which share the same shape.
 *
 * <pre>
 *   sealed = IV | ciphertext | ICV
 * </pre>
 *
 * <p>For the AEADs (AES-GCM, ChaCha20-Poly1305) the "associated data" is authenticated by the
 * cipher itself and the nonce is {@code salt | IV}. For AES-CBC the ICV is an HMAC over
 * {@code associatedData | IV | ciphertext} (encrypt-then-MAC), which is exactly what both IKE and
 * ESP specify. Padding is the caller's job: IKE and ESP trailers differ.
 *
 * <p>{@link #sealInto} and {@link #openInto} work between caller supplied arrays, so the ESP path
 * encrypts straight into the outgoing packet and decrypts into a reused buffer.
 *
 * <p>Not thread safe: each instance caches its JCA objects and is used only from the event loop.
 */
public final class PacketCipher {

    private static final int TAG_BITS = 128;
    private static final int AEAD_ICV_LENGTH = 16;
    private static final int NONCE_LENGTH = 12;

    private final EncryptionAlgorithm encryption_;
    private final IntegrityAlgorithm integrity_;
    private final SecretKeySpec encryptionKey_;
    private final byte[] salt_;

    private final Cipher cipher_;
    private final Mac mac_;

    // Scratch for the AEAD nonce (salt | IV); the parameter specs copy it.
    private final byte[] nonce_;

    private PacketCipher(
            final EncryptionAlgorithm encryption,
            final int keyBits,
            final byte[] encryptionKeyMaterial,
            final IntegrityAlgorithm integrity,
            final byte[] integrityKey) {
        nonce_ = new byte[NONCE_LENGTH];

        encryption_ = encryption;
        integrity_ = integrity;
        final int keyLength = keyBits / Byte.SIZE;
        if (encryptionKeyMaterial.length != encryption.keyMaterialLength(keyBits)) {
            throw new IllegalArgumentException("Wrong key material length: " + encryptionKeyMaterial.length);
        }

        final String keyAlgorithm = encryption == EncryptionAlgorithm.CHACHA20_POLY1305 ? "ChaCha20" : "AES";
        encryptionKey_ = new SecretKeySpec(encryptionKeyMaterial, 0, keyLength, keyAlgorithm);
        salt_ = Arrays.copyOfRange(encryptionKeyMaterial, keyLength, encryptionKeyMaterial.length);
        System.arraycopy(salt_, 0, nonce_, 0, salt_.length);
        try {
            switch (encryption) {
                case AES_GCM_16 -> {
                    cipher_ = Cipher.getInstance("AES/GCM/NoPadding");
                    mac_ = null;
                }
                case CHACHA20_POLY1305 -> {
                    cipher_ = Cipher.getInstance("ChaCha20-Poly1305");
                    mac_ = null;
                }
                default -> {
                    if (integrity == IntegrityAlgorithm.NONE || integrityKey.length != integrity.getKeyLength()) {
                        throw new IllegalArgumentException("AES-CBC needs an integrity key");
                    }

                    cipher_ = Cipher.getInstance("AES/CBC/NoPadding");
                    mac_ = Mac.getInstance(integrity.getJcaName());
                    mac_.init(new SecretKeySpec(integrityKey, integrity.getJcaName()));
                }
            }
        } catch (final GeneralSecurityException e) {
            throw new IllegalStateException(encryption + " is unavailable", e);
        }
    }

    public static PacketCipher create(
            final EncryptionAlgorithm encryption,
            final int keyBits,
            final byte[] encryptionKeyMaterial,
            final IntegrityAlgorithm integrity,
            final byte[] integrityKey) {
        return new PacketCipher(encryption, keyBits, encryptionKeyMaterial, integrity, integrityKey);
    }

    public EncryptionAlgorithm getEncryption() {
        return encryption_;
    }

    public int getIvLength() {
        return encryption_.getIvLength();
    }

    public int getIcvLength() {
        return encryption_.isAead() ? AEAD_ICV_LENGTH : integrity_.getIcvLength();
    }

    public int getAlignment() {
        return encryption_.getAlignment();
    }

    /**
     * The number of bytes {@link #seal} adds around the plaintext.
     */
    public int getOverhead() {
        return getIvLength() + getIcvLength();
    }

    /**
     * Encrypts {@code plaintext}, which must already be padded to {@link #getAlignment()}.
     *
     * <p>{@code associatedData}: the bytes that precede the IV on the wire and must be
     * authenticated. {@code iv}: a fresh IV of {@link #getIvLength()} bytes: unique per key for the
     * AEADs, random for CBC. {@code plaintext}: the padded plaintext. Returns {@code IV |
     * ciphertext | ICV}.
     */
    public byte[] seal(
            final byte[] associatedData,
            final byte[] iv,
            final byte[] plaintext) {
        final byte[] out = new byte[getOverhead() + plaintext.length];
        sealInto(associatedData, associatedData.length, iv, plaintext, 0, plaintext.length, out, 0);

        return out;
    }

    /**
     * Encrypts {@code in[inOffset, inOffset + inLength)} into {@code out} at {@code outOffset} as
     * {@code IV | ciphertext | ICV}, which needs {@link #getOverhead()} more bytes than the input.
     * The associated data is {@code associatedData[0, associatedDataLength)}, and may live in
     * {@code out} itself (an ESP header just before the IV).
     *
     * <p>Returns the number of bytes written.
     */
    public int sealInto(
            final byte[] associatedData,
            final int associatedDataLength,
            final byte[] iv,
            final byte[] in,
            final int inOffset,
            final int inLength,
            final byte[] out,
            final int outOffset) {
        final int ivLength = getIvLength();
        if (iv.length != ivLength) {
            throw new IllegalArgumentException("Wrong IV length: " + iv.length);
        }

        System.arraycopy(iv, 0, out, outOffset, ivLength);
        final int ciphertextOffset = outOffset + ivLength;
        try {
            if (encryption_.isAead()) {
                cipher_.init(Cipher.ENCRYPT_MODE, encryptionKey_, aeadParameters(iv, 0));
                cipher_.updateAAD(associatedData, 0, associatedDataLength);
                return ivLength + cipher_.doFinal(in, inOffset, inLength, out, ciphertextOffset);
            }

            cipher_.init(Cipher.ENCRYPT_MODE, encryptionKey_, new IvParameterSpec(iv));
            final int ciphertextLength = cipher_.doFinal(in, inOffset, inLength, out, ciphertextOffset);
            mac_.update(associatedData, 0, associatedDataLength);
            mac_.update(out, outOffset, ivLength + ciphertextLength);
            final byte[] mac = mac_.doFinal();
            final int icvLength = integrity_.getIcvLength();
            System.arraycopy(mac, 0, out, ciphertextOffset + ciphertextLength, icvLength);

            return ivLength + ciphertextLength + icvLength;
        } catch (final ShortBufferException e) {
            throw new IllegalArgumentException("Output buffer too small", e);
        } catch (final GeneralSecurityException e) {
            throw new IllegalStateException("Encryption failed", e);
        }
    }

    /**
     * Verifies and decrypts {@code IV | ciphertext | ICV}.
     *
     * <p>Returns the padded plaintext.
     *
     * @throws CryptoException if the input is malformed or fails authentication
     */
    public byte[] open(
            final byte[] associatedData,
            final byte[] sealed,
            final int offset,
            final int length) {
        final byte[] out = new byte[Math.max(0, length - getOverhead())];
        final int written = openInto(associatedData, 0, associatedData.length, sealed, offset, length, out, 0);

        return written == out.length ? out : Arrays.copyOf(out, written);
    }

    public byte[] open(
            final byte[] associatedData,
            final byte[] sealed) {
        return open(associatedData, sealed, 0, sealed.length);
    }

    /**
     * Verifies and decrypts {@code IV | ciphertext | ICV} from {@code in} into {@code out}, which
     * needs room for {@code length - getOverhead()} bytes. Nothing is written unless the input
     * authenticates.
     *
     * <p>Returns the length of the padded plaintext.
     *
     * @throws CryptoException if the input is malformed or fails authentication
     */
    public int openInto(
            final byte[] associatedData,
            final int associatedDataOffset,
            final int associatedDataLength,
            final byte[] in,
            final int offset,
            final int length,
            final byte[] out,
            final int outOffset) {
        final int ivLength = getIvLength();
        final int icvLength = getIcvLength();
        final int ciphertextLength = length - ivLength - icvLength;
        // Only CBC needs whole blocks. The AEADs are stream modes, and peers pad them as they
        // please: strongSwan, for one, sends IKE SK payloads with no padding at all.
        if (ciphertextLength < 0 || (!encryption_.isAead() && ciphertextLength % getAlignment() != 0)) {
            throw new CryptoException("Encrypted data has an invalid length: " + length);
        }

        try {
            if (encryption_.isAead()) {
                cipher_.init(Cipher.DECRYPT_MODE, encryptionKey_, aeadParameters(in, offset));
                cipher_.updateAAD(associatedData, associatedDataOffset, associatedDataLength);
                return cipher_.doFinal(in, offset + ivLength, ciphertextLength + icvLength, out, outOffset);
            }

            // Encrypt-then-MAC: verify before decrypting anything.
            mac_.update(associatedData, associatedDataOffset, associatedDataLength);
            mac_.update(in, offset, ivLength + ciphertextLength);
            final byte[] mac = mac_.doFinal();
            if (!constantTimeEquals(mac, in, offset + ivLength + ciphertextLength, icvLength)) {
                throw new CryptoException("Integrity check failed");
            }

            cipher_.init(Cipher.DECRYPT_MODE, encryptionKey_, new IvParameterSpec(in, offset, ivLength));
            return cipher_.doFinal(in, offset + ivLength, ciphertextLength, out, outOffset);
        } catch (final AEADBadTagException e) {
            throw new CryptoException("Authentication tag mismatch", e);
        } catch (final ShortBufferException e) {
            throw new IllegalArgumentException("Output buffer too small", e);
        } catch (final GeneralSecurityException e) {
            throw new CryptoException("Decryption failed", e);
        }
    }

    /**
     * The AEAD nonce, {@code salt | IV}, with the IV read from {@code iv[ivOffset...]}.
     */
    private AlgorithmParameterSpec aeadParameters(
            final byte[] iv,
            final int ivOffset) {
        System.arraycopy(iv, ivOffset, nonce_, salt_.length, getIvLength());
        return encryption_ == EncryptionAlgorithm.CHACHA20_POLY1305
                ? new IvParameterSpec(nonce_)
                : new GCMParameterSpec(TAG_BITS, nonce_);
    }

    /**
     * Compares {@code expected[0, length)} with {@code actual[offset, offset + length)} in time
     * that does not depend on where they differ.
     */
    private static boolean constantTimeEquals(
            final byte[] expected,
            final byte[] actual,
            final int offset,
            final int length) {
        int difference = 0;
        for (int i = 0; i < length; i++) {
            difference |= expected[i] ^ actual[offset + i];
        }

        return difference == 0;
    }

}
