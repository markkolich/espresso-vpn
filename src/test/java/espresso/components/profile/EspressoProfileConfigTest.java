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

package espresso.components.profile;

import espresso.exceptions.EspressoException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

public final class EspressoProfileConfigTest {

    @Test
    public void acceptsEitherSpellingOfEachCipher() {
        assertEquals(ProfileConfig.AES_256_GCM, EspressoProfileConfig.toProfileEncryption("AES-256-GCM"));
        assertEquals(ProfileConfig.AES_256_GCM, EspressoProfileConfig.toProfileEncryption("aes-256-gcm"));
        // Profiles need Apple's spelling, without the hyphen.
        assertEquals("ChaCha20Poly1305", EspressoProfileConfig.toProfileEncryption("ChaCha20-Poly1305"));
        assertEquals("ChaCha20Poly1305", EspressoProfileConfig.toProfileEncryption("ChaCha20Poly1305"));
        assertEquals("ChaCha20Poly1305", EspressoProfileConfig.toProfileEncryption(" chacha20-poly1305 "));
    }

    @Test
    public void rejectsAnythingElse() {
        assertThrows(EspressoException.class, () -> EspressoProfileConfig.toProfileEncryption("AES-128-GCM"));
        assertThrows(EspressoException.class, () -> EspressoProfileConfig.toProfileEncryption("3DES"));
    }

}
