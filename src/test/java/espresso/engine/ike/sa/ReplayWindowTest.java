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

package espresso.engine.ike.sa;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class ReplayWindowTest {

    @Test
    public void rejectsZeroAndDuplicatesTest() {
        final ReplayWindow window = new ReplayWindow();
        assertFalse(window.check(0L));
        assertTrue(receive(window, 1L));
        assertFalse(receive(window, 1L));
    }

    @Test
    public void tellsTheNewestFromLatePacketsTest() {
        final ReplayWindow window = new ReplayWindow();
        assertTrue(window.isNewest(1L));
        assertTrue(receive(window, 5L));
        assertTrue(window.isNewest(6L));
        // 3 is still acceptable, but late.
        assertTrue(window.check(3L));
        assertFalse(window.isNewest(3L));
        assertFalse(window.isNewest(5L));
    }

    @Test
    public void acceptsReorderingWithinTheWindowTest() {
        final ReplayWindow window = new ReplayWindow();
        assertTrue(receive(window, 100L));
        assertTrue(receive(window, 98L));
        assertTrue(receive(window, 99L));
        assertFalse(receive(window, 98L));
        assertTrue(receive(window, 101L));
    }

    @Test
    public void rejectsTooOldTest() {
        final ReplayWindow window = new ReplayWindow();
        assertTrue(receive(window, 5000L));
        assertFalse(receive(window, 5000L - ReplayWindow.SIZE));
        assertTrue(receive(window, 5000L - ReplayWindow.SIZE + 1));
    }

    @Test
    public void jumpClearsStaleBitsTest() {
        final ReplayWindow window = new ReplayWindow();
        assertTrue(receive(window, 1L));
        // 1 + SIZE lands on the same ring slot as 1 and must not be mistaken for a replay.
        assertTrue(receive(window, 1L + ReplayWindow.SIZE));
        assertTrue(receive(window, 2L + ReplayWindow.SIZE));
    }

    @Test
    public void checkDoesNotMoveTheWindowTest() {
        final ReplayWindow window = new ReplayWindow();
        assertTrue(receive(window, 10L));
        // A forged packet with a huge sequence number fails authentication after check().
        assertTrue(window.check(1_000_000L));
        assertTrue(receive(window, 9L));
    }

    private static boolean receive(
            final ReplayWindow window,
            final long sequence) {
        if (!window.check(sequence)) {
            return false;
        }

        window.accept(sequence);
        return true;
    }

}
