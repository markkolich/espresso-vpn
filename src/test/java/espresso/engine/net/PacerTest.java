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
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class PacerTest {

    private static final int MSS = 1360;
    private static final long NANOS_PER_MILLI = 1_000_000L;

    @Test
    public void sendsUnpacedBeforeTheFirstRoundTripTest() {
        final Pacer pacer = new Pacer();
        assertEquals(Long.MAX_VALUE, pacer.available(0L, 10 * MSS, Integer.MAX_VALUE, -1L, MSS));
        assertEquals(0L, pacer.delayNanos(MSS));
    }

    @Test
    public void spreadsTheWindowOverTheRoundTripInSlowStartTest() {
        final Pacer pacer = new Pacer();
        // 100 segments over 4 ms, doubled in slow start: 68 bytes a microsecond, in bursts of
        // at most 2 ms (136,000 bytes), not the whole window at once and then nothing.
        final int cwnd = 100 * MSS;
        assertAbout(136_000L, pacer.available(0L, cwnd, Integer.MAX_VALUE, 4_000L, MSS));
        pacer.sent(136_000);
        assertTrue(pacer.available(0L, cwnd, Integer.MAX_VALUE, 4_000L, MSS) <= 0L);
        // A segment's worth of credit comes back in 20 microseconds.
        assertAbout(20_000L, pacer.delayNanos(MSS));
        // After 1 ms, 1 ms of data.
        assertAbout(68_000L, pacer.available(NANOS_PER_MILLI, cwnd, Integer.MAX_VALUE, 4_000L, MSS));
        // Idle for a long time, credit stops at one burst.
        assertAbout(136_000L, pacer.available(500 * NANOS_PER_MILLI, cwnd, Integer.MAX_VALUE, 4_000L, MSS));
    }

    @Test
    public void pacesCloserToTheWindowInCongestionAvoidanceTest() {
        final Pacer pacer = new Pacer();
        // 100,000 bytes over 1 ms, times 1.2: 120 bytes a microsecond, so 2 ms is 240,000.
        assertAbout(240_000L, pacer.available(0L, 100_000, 50_000, 1_000L, MSS));
    }

    @Test
    public void alwaysAllowsTwoSegmentsTest() {
        final Pacer pacer = new Pacer();
        // Two segments over 100 ms is far less than two segments per 2 ms.
        assertEquals(2L * MSS, pacer.available(0L, 2 * MSS, Integer.MAX_VALUE, 100_000L, MSS));
    }

    @Test
    public void restartsTheWindowAfterAnIdleSpellLongerThanTheRtoTest() {
        final int initial = 10 * MSS;
        assertEquals(initial, CongestionControl.restartWindow(500 * MSS, initial, 1_000L, 200L));
        assertEquals(500 * MSS, CongestionControl.restartWindow(500 * MSS, initial, 150L, 200L));
        assertEquals(4 * MSS, CongestionControl.restartWindow(4 * MSS, initial, 1_000L, 200L));
    }

    private static void assertAbout(
            final long expected,
            final long actual) {
        assertTrue(Math.abs(expected - actual) <= 1L, () -> "expected about " + expected + ", was " + actual);
    }

}
