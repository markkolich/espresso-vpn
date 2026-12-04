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

import java.util.Arrays;
import java.util.Optional;

/**
 * The encryption transforms (transform type 1) Espresso accepts, for both IKE and ESP.
 */
public enum EncryptionAlgorithm {

    /**
     * AES-CBC (RFC 3602 for ESP, RFC 7296 for IKE); needs a separate integrity transform.
     */
    AES_CBC(12, false, 16, 0, 16),

    /**
     * AES-GCM with a 16 byte ICV (RFC 4106 for ESP, RFC 5282 for IKE); an AEAD, so no integrity
     * transform. Its key material is the AES key followed by a 4 byte salt.
     */
    AES_GCM_16(20, true, 8, 4, 4),

    /**
     * ChaCha20-Poly1305 (RFC 7634, for IKE and ESP); an AEAD with a 16 byte tag, the same layout
     * as AES-GCM: a 256-bit key followed by a 4 byte salt, and an 8 byte IV. It has no Key Length
     * attribute. It uses only 32-bit integer arithmetic, so on CPUs without AES instructions
     * (many ARM boards) it is much faster than AES-GCM.
     */
    CHACHA20_POLY1305(28, true, 8, 4, 4);

    private static final int CHACHA20_KEY_BITS = 256;

    private final int id_;
    private final boolean aead_;
    private final int ivLength_;
    private final int saltLength_;
    private final int alignment_;

    EncryptionAlgorithm(
            final int id,
            final boolean aead,
            final int ivLength,
            final int saltLength,
            final int alignment) {
        id_ = id;
        aead_ = aead;
        ivLength_ = ivLength;
        saltLength_ = saltLength;
        alignment_ = alignment;
    }

    public int getId() {
        return id_;
    }

    public boolean isAead() {
        return aead_;
    }

    public int getIvLength() {
        return ivLength_;
    }

    public int getSaltLength() {
        return saltLength_;
    }

    /**
     * What the plaintext, padding and trailer must add up to a multiple of: the block size for
     * CBC, and 4 bytes (the ESP minimum) for GCM.
     */
    public int getAlignment() {
        return alignment_;
    }

    /**
     * Key material needed for a key of {@code keyBits}: the key plus any salt.
     */
    public int keyMaterialLength(
            final int keyBits) {
        return keyBits / Byte.SIZE + saltLength_;
    }

    /**
     * Whether a transform's Key Length attribute ({@code -1} when absent) is acceptable: AES needs
     * one of 128 or 256, ChaCha20-Poly1305 must have none (RFC 7634 2).
     */
    public boolean acceptsKeyLengthAttribute(
            final int keyLength) {
        return this == CHACHA20_POLY1305 ? keyLength < 0 : keyLength == 128 || keyLength == 256;
    }

    /**
     * The key length in bits for a transform's Key Length attribute.
     */
    public int keyBits(
            final int keyLengthAttribute) {
        return this == CHACHA20_POLY1305 ? CHACHA20_KEY_BITS : keyLengthAttribute;
    }

    /**
     * Whether transforms for this algorithm carry a Key Length attribute.
     */
    public boolean hasKeyLengthAttribute() {
        return this != CHACHA20_POLY1305;
    }

    public static Optional<EncryptionAlgorithm> of(
            final int id) {
        return Arrays.stream(values())
                .filter(alg -> alg.id_ == id)
                .findFirst();
    }

}
