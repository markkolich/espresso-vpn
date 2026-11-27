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
 * The integrity transforms (transform type 3) Espresso accepts, used with AES-CBC.
 */
public enum IntegrityAlgorithm {

    NONE(0, null, 0, 0),
    HMAC_SHA2_256_128(12, "HmacSHA256", 32, 16),
    HMAC_SHA2_384_192(13, "HmacSHA384", 48, 24),
    HMAC_SHA2_512_256(14, "HmacSHA512", 64, 32);

    private final int id_;
    private final String jcaName_;
    private final int keyLength_;
    private final int icvLength_;

    IntegrityAlgorithm(
            final int id,
            final String jcaName,
            final int keyLength,
            final int icvLength) {
        id_ = id;
        jcaName_ = jcaName;
        keyLength_ = keyLength;
        icvLength_ = icvLength;
    }

    public int getId() {
        return id_;
    }

    public String getJcaName() {
        return jcaName_;
    }

    public int getKeyLength() {
        return keyLength_;
    }

    public int getIcvLength() {
        return icvLength_;
    }

    public static Optional<IntegrityAlgorithm> of(
            final int id) {
        return Arrays.stream(values())
                .filter(alg -> alg.id_ == id)
                .findFirst();
    }

}
