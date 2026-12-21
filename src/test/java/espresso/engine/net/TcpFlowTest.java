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

package espresso.engine.net;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

public final class TcpFlowTest {

    @Test
    public void theCongestionWindowGrowsUpToItsCapAndNeverWrapsTest() {
        assertEquals(15_000, CongestionControl.grownWindow(14_000, 1_000));
        assertEquals(CongestionControl.MAX_CWND,
                CongestionControl.grownWindow(CongestionControl.MAX_CWND - 100, 1_460));
        assertEquals(CongestionControl.MAX_CWND, CongestionControl.grownWindow(CongestionControl.MAX_CWND, 1_460));
        // Grown a segment per ACK for long enough, an int would have wrapped negative.
        int cwnd = 14_600;
        for (int i = 0; i < 3_000_000; i++) {
            cwnd = CongestionControl.grownWindow(cwnd, 1_460);
        }

        assertEquals(CongestionControl.MAX_CWND, cwnd);
    }

}
