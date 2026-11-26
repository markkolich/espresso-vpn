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

/**
 * Settings for generated {@code .mobileconfig} profiles, read from {@code espresso.profile}.
 */
public interface ProfileConfig {

    String PROFILE_CONFIG_PATH = "profile";

    String REMOTE_ADDRESS_PROP = "remote-address";
    String DISPLAY_NAME_PROP = "display-name";
    String ENCRYPTION_PROP = "encryption";

    String AES_256_GCM = "AES-256-GCM";
    String CHACHA20_POLY1305 = "ChaCha20Poly1305";

    /**
     * The DNS name (or address) devices connect to.
     */
    String getRemoteAddress();

    /**
     * The VPN's name in iOS/macOS Settings.
     */
    String getDisplayName();

    /**
     * The profile's EncryptionAlgorithm, for both the IKE and Child SAs: {@link #AES_256_GCM}, or
     * {@link #CHACHA20_POLY1305}, which is much faster on a server without AES instructions.
     */
    String getEncryption();

}
