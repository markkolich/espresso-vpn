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

package espresso.engine.metrics;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

public final class ThroughputMeterTest {

    private static final long SECOND = 1_000L;
    private static final long DAY = 24L * 60 * 60 * SECOND;

    @Test
    public void currentRateIsTheLastFiveCompleteSecondsTest() {
        final ThroughputMeter meter = new ThroughputMeter(0L);
        for (int s = 0; s < 5; s++) {
            meter.add(s * SECOND + 100, 1_000L, 250L);
        }

        // 5,000 bytes down in 5 seconds is 8,000 bit/s; 1,250 up is 2,000.
        final ThroughputMeter.Snapshot snapshot = meter.snapshot(5 * SECOND);
        assertEquals(8_000L, snapshot.down());
        assertEquals(2_000L, snapshot.up());
        // The second still being counted doesn't count yet.
        meter.add(5 * SECOND + 500, 1_000_000L, 0L);
        assertEquals(8_000L, meter.snapshot(5 * SECOND + 600).down());
    }

    @Test
    public void liveIsEachOfTheLastCompleteSecondsOldestFirstTest() {
        final ThroughputMeter meter = new ThroughputMeter(0L);
        meter.add(100 * SECOND + 100, 1_000L, 10L);
        meter.add(101 * SECOND + 100, 2_000L, 20L);
        // Not yet: the second still being counted.
        meter.add(102 * SECOND + 100, 9_000L, 90L);
        final ThroughputMeter.Live live = meter.live(102 * SECOND + 500);
        assertEquals(101L, live.second());
        assertEquals(ThroughputMeter.LIVE_SECONDS, live.down().size());
        assertEquals(ThroughputMeter.LIVE_SECONDS, live.up().size());
        final int newest = ThroughputMeter.LIVE_SECONDS - 1;

        assertEquals(16_000L, live.down().get(newest));
        assertEquals(8_000L, live.down().get(newest - 1));
        assertEquals(160L, live.up().get(newest));
        assertEquals(0L, live.down().get(newest - 2));
        // A minute and more later, it has all moved out.
        assertEquals(0L, meter.live(200 * SECOND).down().stream().mapToLong(Long::longValue).sum());
    }

    @Test
    public void peakIsTheBusiestWindowOfTheLastDayTest() {
        final ThroughputMeter meter = new ThroughputMeter(0L);
        // A one-second burst of 1 MB: every 5-second window holding it averages 1.6 Mbit/s.
        meter.add(10 * SECOND, 1_000_000L, 0L);
        final ThroughputMeter.Snapshot later = meter.snapshot(60 * SECOND);
        assertEquals(0L, later.down(), "quiet now");
        assertEquals(1_600_000L, later.peakDown());
        assertEquals(0L, later.peakUp());
        // Still the peak a day later, less a minute; gone after a whole day.
        assertEquals(1_600_000L, meter.snapshot(DAY - 60 * SECOND).peakDown());
        assertEquals(0L, meter.snapshot(DAY + 60 * SECOND).peakDown());
    }

    @Test
    public void longQuietGapsLeaveNothingBehindTest() {
        final ThroughputMeter meter = new ThroughputMeter(0L);
        meter.add(SECOND, 1_000L, 1_000L);
        // Two minutes of nothing, longer than the ring of seconds.
        meter.add(121 * SECOND, 5_000L, 0L);
        final ThroughputMeter.Snapshot snapshot = meter.snapshot(122 * SECOND);
        assertEquals(8_000L, snapshot.down());
        assertEquals(0L, snapshot.up());
        assertEquals(8_000L, snapshot.peakDown());
    }

    @Test
    public void handlesANegativeMonotonicClockTest() {
        // System.nanoTime() may be negative.
        final ThroughputMeter meter = new ThroughputMeter(-10 * SECOND);
        for (int s = -10; s < -5; s++) {
            meter.add(s * SECOND, 1_000L, 0L);
        }

        assertEquals(8_000L, meter.snapshot(-5 * SECOND).down());
    }

    @Test
    public void restoresTheDaysPeaksMovedOnByTheMinutesDownTest() {
        final ThroughputMeter meter = new ThroughputMeter(0L);
        for (int s = 0; s < 5; s++) {
            meter.add(s * SECOND + 100, 1_000L, 250L);
        }

        final ThroughputMeter.Snapshot before = meter.snapshot(70 * SECOND);
        final ThroughputMeter.Peaks peaks = meter.peaks(70 * SECOND);

        // A new process, its clock elsewhere, 2 minutes later: the same peak, 2 minutes further back.
        final ThroughputMeter restored = new ThroughputMeter(9_000 * SECOND);
        restored.restore(peaks, 9_000 * SECOND, 2L);
        assertEquals(before.peakDown(), restored.snapshot(9_000 * SECOND).peakDown());
        assertEquals(before.peakUp(), restored.snapshot(9_000 * SECOND).peakUp());
        assertEquals(8_000L, before.peakDown());
    }

}
