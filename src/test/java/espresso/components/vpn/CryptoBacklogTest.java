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

package espresso.components.vpn;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class CryptoBacklogTest {

    @Test
    public void capsPacketsTest() {
        final CryptoBacklog backlog = new CryptoBacklog(2, 1_000_000L);
        assertTrue(backlog.reserve(100));
        assertTrue(backlog.reserve(100));
        assertFalse(backlog.reserve(100));
        backlog.release(1, 100L);
        assertTrue(backlog.reserve(100));
    }

    /**
     * Big datagrams fill the byte cap long before the packet cap.
     */
    @Test
    public void capsBytesTest() {
        final CryptoBacklog backlog = new CryptoBacklog(8_192, 10_000L);
        assertTrue(backlog.reserve(4_000));
        assertTrue(backlog.reserve(4_000));
        assertFalse(backlog.reserve(4_000), "12,000 bytes would be over");
        assertTrue(backlog.reserve(2_000), "exactly 10,000");
        assertEquals(3, backlog.packets());
        assertEquals(10_000L, backlog.bytes());
        backlog.release(3, 10_000L);
        assertEquals(0, backlog.packets());
        assertEquals(0L, backlog.bytes());
    }

}
