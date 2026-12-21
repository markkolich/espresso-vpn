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

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.OptionalLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class LatencyHistoryTest {

    private static final long MINUTE = TrafficHistory.BUCKET_MILLIS;

    @Test
    public void keepsEachMinutesLowestRoundTripTest() {
        final LatencyHistory history = new LatencyHistory(0L);
        history.add(1_000L, 42_000L);
        history.add(2_000L, 38_500L);
        history.add(59_999L, 120_000L);
        final List<Long> lowest = history.snapshot(59_999L).lowestMicros();
        assertEquals(TrafficHistory.BUCKETS, lowest.size());
        assertEquals(38_500L, lowest.get(lowest.size() - 1));
    }

    @Test
    public void minutesWithoutTrafficHaveNoneTest() {
        final LatencyHistory history = new LatencyHistory(0L);
        history.add(0L, 5_000L);
        history.add(3 * MINUTE, 7_000L);
        final List<Long> lowest = history.snapshot(4 * MINUTE).lowestMicros();
        final int newest = lowest.size() - 1;
        assertEquals(LatencyHistory.NONE, lowest.get(newest));
        assertEquals(7_000L, lowest.get(newest - 1));
        assertEquals(LatencyHistory.NONE, lowest.get(newest - 2));
        assertEquals(LatencyHistory.NONE, lowest.get(newest - 3));
        assertEquals(5_000L, lowest.get(newest - 4));
    }

    @Test
    public void everythingRollsOffAfterADayTest() {
        final LatencyHistory history = new LatencyHistory(0L);
        history.add(0L, 5_000L);
        final LatencyHistory.Snapshot snapshot = history.snapshot(TrafficHistory.BUCKETS * MINUTE);
        assertTrue(snapshot.lowestMicros().stream().allMatch(micros -> micros == LatencyHistory.NONE));
        assertEquals(OptionalLong.empty(), snapshot.recent(5));
    }

    @Test
    public void recentIsTheLowestOfTheLastFewMinutesTest() {
        final LatencyHistory history = new LatencyHistory(0L);
        history.add(0L, 1_000L);
        history.add(10 * MINUTE, 9_000L);
        history.add(12 * MINUTE, 8_000L);
        final LatencyHistory.Snapshot snapshot = history.snapshot(13 * MINUTE);
        // The 1 ms minute is too old to count as now.
        assertEquals(OptionalLong.of(8_000L), snapshot.recent(5));
        assertEquals(OptionalLong.empty(), history.snapshot(20 * MINUTE).recent(5));
    }

}
