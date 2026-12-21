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

package espresso.engine.metrics;

import com.google.common.collect.ImmutableList;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

public final class GaugeHistoryTest {

    private static final long MINUTE = TrafficHistory.BUCKET_MILLIS;

    @Test
    public void keepsEachMinutesPeakAndCarriesTheValueThroughQuietMinutesTest() {
        final GaugeHistory history = new GaugeHistory(0L);
        history.set(0L, 4L);
        history.set(10_000L, 9L);
        history.set(20_000L, 2L);
        // Nothing changes in minutes 1 and 2: two stayed open.
        history.set(3 * MINUTE + 1L, 0L);
        final GaugeHistory.Snapshot snapshot = history.snapshot(4 * MINUTE);
        final List<Long> peaks = snapshot.peaks();
        assertEquals(TrafficHistory.BUCKETS, peaks.size());
        assertEquals(ImmutableList.of(9L, 2L, 2L, 2L, 0L), peaks.subList(peaks.size() - 5, peaks.size()));
        assertEquals(0L, snapshot.current());
    }

    @Test
    public void longQuietSpellsHoldTheValueTest() {
        final GaugeHistory history = new GaugeHistory(0L);
        history.set(0L, 3L);
        final GaugeHistory.Snapshot snapshot = history.snapshot(2 * TrafficHistory.BUCKETS * MINUTE);
        assertEquals(3L, snapshot.peaks().get(0));
        assertEquals(3L, snapshot.current());
    }

}
