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

package espresso.components.state;

import com.typesafe.config.Config;
import curacao.annotations.Component;
import curacao.annotations.Injectable;
import espresso.components.config.EspressoConfig;
import espresso.exceptions.EspressoException;

import java.nio.file.Path;
import java.time.Duration;

@Component
public final class EspressoStateConfig implements StateConfig {

    private final Path dir_;
    private final Duration saveInterval_;

    @Injectable
    public EspressoStateConfig(
            final EspressoConfig espressoConfig) {
        final Config config = espressoConfig.getEspressoConfig().getConfig(STATE_CONFIG_PATH);
        final String dir = config.getString(DIR_PROP).trim();
        dir_ = dir.isEmpty() ? null : Path.of(dir);
        saveInterval_ = config.getDuration(SAVE_INTERVAL_PROP);
        if (saveInterval_.isZero() || saveInterval_.isNegative()) {
            throw new EspressoException("'espresso.state.save-interval' must be more than zero");
        }
    }

    @Override
    public Path getDir() {
        return dir_;
    }

    @Override
    public Duration getSaveInterval() {
        return saveInterval_;
    }

}
