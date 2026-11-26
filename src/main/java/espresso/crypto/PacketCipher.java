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

package espresso.crypto;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * Authenticated encryption for one direction of one SA: the IKE SK payload (RFC 7296 3.14,
 * RFC 5282) or ESP (RFC 4303, RFC 4106), which share the same shape.
 *
 * <pre>
 *   sealed = IV | ciphertext | ICV
 * </pre>
 *
 * <p>For AES-GCM the "associated data" is authenticated by GCM itself and the nonce is
 * {@code salt | IV}. For AES-CBC the ICV is an HMAC over {@code associatedData | IV | ciphertext}
 * (encrypt-then-MAC), which is exactly what both IKE and ESP specify. Padding is the caller's
 * job: IKE and ESP trailers differ.
 *
 * <p>Not thread safe: each instance caches its JCA objects and is used only from the event loop.
 */
public final class PacketCipher {

    private static final int GCM_TAG_BITS = 128;
    private static final int GCM_ICV_LENGTH = 16;

    private final EncryptionAlgorithm encryption_;
    private final IntegrityAlgorithm integrity_;
    private final SecretKeySpec encryptionKey_;
    private final byte[] salt_;
    private final SecretKeySpec integrityKey_;

    private final Cipher cipher_;
    private final Mac mac_;

    private PacketCipher(
            final EncryptionAlgorithm encryption,
            final int keyBits,
            final byte[] encryptionKeyMaterial,
            final IntegrityAlgorithm integrity,
            final byte[] integrityKey) {
        encryption_ = encryption;
        integrity_ = integrity;
        final int keyLength = keyBits / Byte.SIZE;
        if (encryptionKeyMaterial.length != encryption.keyMaterialLength(keyBits)) {
            throw new IllegalArgumentException("Wrong key material length: " + encryptionKeyMaterial.length);
        }
        encryptionKey_ = new SecretKeySpec(encryptionKeyMaterial, 0, keyLength, "AES");
        salt_ = Arrays.copyOfRange(encryptionKeyMaterial, keyLength, encryptionKeyMaterial.length);
        try {
            if (encryption.isAead()) {
                cipher_ = Cipher.getInstance("AES/GCM/NoPadding");
                mac_ = null;
                integrityKey_ = null;
            } else {
                if (integrity == IntegrityAlgorithm.NONE || integrityKey.length != integrity.getKeyLength()) {
                    throw new IllegalArgumentException("AES-CBC needs an integrity key");
                }
                cipher_ = Cipher.getInstance("AES/CBC/NoPadding");
                integrityKey_ = new SecretKeySpec(integrityKey, integrity.getJcaName());
                mac_ = Mac.getInstance(integrity.getJcaName());
                mac_.init(integrityKey_);
            }
        } catch (final GeneralSecurityException e) {
            throw new IllegalStateException("AES is unavailable", e);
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
        return encryption_.isAead() ? GCM_ICV_LENGTH : integrity_.getIcvLength();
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
     * @param associatedData the bytes that precede the IV on the wire and must be authenticated
     * @param iv a fresh IV of {@link #getIvLength()} bytes: unique per key for GCM, random for CBC
     * @param plaintext the padded plaintext
     * @return {@code IV | ciphertext | ICV}
     */
    public byte[] seal(
            final byte[] associatedData,
            final byte[] iv,
            final byte[] plaintext) {
        if (iv.length != getIvLength()) {
            throw new IllegalArgumentException("Wrong IV length: " + iv.length);
        }
        try {
            if (encryption_.isAead()) {
                cipher_.init(Cipher.ENCRYPT_MODE, encryptionKey_, new GCMParameterSpec(GCM_TAG_BITS,
                        Bytes.concat(salt_, iv)));
                cipher_.updateAAD(associatedData);
                return Bytes.concat(iv, cipher_.doFinal(plaintext));
            }
            cipher_.init(Cipher.ENCRYPT_MODE, encryptionKey_, new IvParameterSpec(iv));
            final byte[] ciphertext = cipher_.doFinal(plaintext);
            return Bytes.concat(iv, ciphertext, cbcIcv(associatedData, iv, ciphertext));
        } catch (final GeneralSecurityException e) {
            throw new IllegalStateException("Encryption failed", e);
        }
    }

    /**
     * Verifies and decrypts {@code IV | ciphertext | ICV}.
     *
     * @return the padded plaintext
     * @throws CryptoException if the input is malformed or fails authentication
     */
    public byte[] open(
            final byte[] associatedData,
            final byte[] sealed,
            final int offset,
            final int length) {
        final int ivLength = getIvLength();
        final int icvLength = getIcvLength();
        final int ciphertextLength = length - ivLength - icvLength;
        // Only CBC needs whole blocks. GCM is a stream mode, and peers pad it as they please:
        // strongSwan, for one, sends IKE SK payloads with no padding at all.
        if (ciphertextLength < 0 || (!encryption_.isAead() && ciphertextLength % getAlignment() != 0)) {
            throw new CryptoException("Encrypted data has an invalid length: " + length);
        }
        try {
            if (encryption_.isAead()) {
                final byte[] nonce = Bytes.concat(salt_, Arrays.copyOfRange(sealed, offset, offset + ivLength));
                cipher_.init(Cipher.DECRYPT_MODE, encryptionKey_, new GCMParameterSpec(GCM_TAG_BITS, nonce));
                cipher_.updateAAD(associatedData);
                return cipher_.doFinal(sealed, offset + ivLength, ciphertextLength + icvLength);
            }
            final byte[] iv = Arrays.copyOfRange(sealed, offset, offset + ivLength);
            final int ciphertextOffset = offset + ivLength;
            final int icvOffset = ciphertextOffset + ciphertextLength;
            final byte[] ciphertext = Arrays.copyOfRange(sealed, ciphertextOffset, icvOffset);
            final byte[] icv = Arrays.copyOfRange(sealed, icvOffset, offset + length);
            if (!Bytes.constantTimeEquals(icv, cbcIcv(associatedData, iv, ciphertext))) {
                throw new CryptoException("Integrity check failed");
            }
            cipher_.init(Cipher.DECRYPT_MODE, encryptionKey_, new IvParameterSpec(iv));
            return cipher_.doFinal(ciphertext);
        } catch (final AEADBadTagException e) {
            throw new CryptoException("Authentication tag mismatch", e);
        } catch (final GeneralSecurityException e) {
            throw new CryptoException("Decryption failed", e);
        }
    }

    public byte[] open(
            final byte[] associatedData,
            final byte[] sealed) {
        return open(associatedData, sealed, 0, sealed.length);
    }

    private byte[] cbcIcv(
            final byte[] associatedData,
            final byte[] iv,
            final byte[] ciphertext) {
        mac_.update(associatedData);
        mac_.update(iv);
        mac_.update(ciphertext);
        return Arrays.copyOf(mac_.doFinal(), integrity_.getIcvLength());
    }

}
