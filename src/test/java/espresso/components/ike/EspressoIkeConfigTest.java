/*
 * Copyright (c) 2027 Mark S. Kolich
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

package espresso.components.ike;

import espresso.exceptions.EspressoException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertThrows;

public final class EspressoIkeConfigTest {

    /**
     * At 20 key exchanges a second, at most 40 a second COOKIE or not, 10 more from the reserve
     * and 5 from the known-source pool, 165 can start in the 2 seconds an IKE SA is too young to
     * evict: a flood at that rate could keep 165 slots young.
     */
    @Test
    public void refusesAHalfOpenLimitTheCeilingCanKeepYoungTest() {
        EspressoIkeConfig.checkHalfOpenLimit(256, 20);
        EspressoIkeConfig.checkHalfOpenLimit(166, 20);
        assertThrows(EspressoException.class, () -> EspressoIkeConfig.checkHalfOpenLimit(165, 20));
        assertThrows(EspressoException.class, () -> EspressoIkeConfig.checkHalfOpenLimit(64, 20));
        EspressoIkeConfig.checkHalfOpenLimit(7, 1);
    }

}
