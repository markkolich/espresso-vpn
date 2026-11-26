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

import com.typesafe.config.Config;
import curacao.annotations.Component;
import curacao.annotations.Injectable;
import espresso.components.config.EspressoConfig;
import espresso.exceptions.EspressoException;

@Component
public final class EspressoProfileConfig implements ProfileConfig {

    private final String remoteAddress_;
    private final String displayName_;
    private final String encryption_;

    @Injectable
    public EspressoProfileConfig(
            final EspressoConfig espressoConfig) {
        final Config config = espressoConfig.getEspressoConfig().getConfig(PROFILE_CONFIG_PATH);
        remoteAddress_ = config.getString(REMOTE_ADDRESS_PROP);
        displayName_ = config.getString(DISPLAY_NAME_PROP);
        encryption_ = config.getString(ENCRYPTION_PROP);
        if (!AES_256_GCM.equals(encryption_) && !CHACHA20_POLY1305.equals(encryption_)) {
            throw new EspressoException("'espresso.profile.encryption' must be \"" + AES_256_GCM + "\" or \""
                    + CHACHA20_POLY1305 + "\": " + encryption_);
        }
    }

    @Override
    public String getRemoteAddress() {
        return remoteAddress_;
    }

    @Override
    public String getDisplayName() {
        return displayName_;
    }

    @Override
    public String getEncryption() {
        return encryption_;
    }

}
