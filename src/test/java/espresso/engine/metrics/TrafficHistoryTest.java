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

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

public final class TrafficHistoryTest {

    private static final long MINUTE = TrafficHistory.BUCKET_MILLIS;

    @Test
    public void addsToTheCurrentMinuteTest() {
        final TrafficHistory history = new TrafficHistory(0L);
        history.add(1_000L, 100L, 0L);
        history.add(59_999L, 0L, 50L);
        final TrafficHistory.Snapshot snapshot = history.snapshot(59_999L);
        assertEquals(TrafficHistory.BUCKETS, snapshot.received().size());
        assertEquals(100L, last(snapshot.received()));
        assertEquals(50L, last(snapshot.sent()));
    }

    @Test
    public void olderMinutesMoveBackAndQuietOnesAreZeroTest() {
        final TrafficHistory history = new TrafficHistory(0L);
        history.add(0L, 1L, 0L);
        history.add(3 * MINUTE, 4L, 0L);
        final List<Long> received = history.snapshot(5 * MINUTE).received();
        final int newest = received.size() - 1;
        assertEquals(0L, received.get(newest));
        assertEquals(0L, received.get(newest - 1));
        assertEquals(4L, received.get(newest - 2));
        assertEquals(0L, received.get(newest - 3));
        assertEquals(0L, received.get(newest - 4));
        assertEquals(1L, received.get(newest - 5));
    }

    @Test
    public void forgetsAnythingOlderThanADayTest() {
        final TrafficHistory history = new TrafficHistory(0L);
        history.add(0L, 7L, 7L);
        assertEquals(7L, history.snapshot((TrafficHistory.BUCKETS - 1) * MINUTE).received().get(0));
        final List<Long> aDayLater = history.snapshot(TrafficHistory.BUCKETS * MINUTE).received();
        assertEquals(0L, sum(aDayLater));

        history.add(10 * TrafficHistory.BUCKETS * MINUTE, 3L, 0L);
        final List<Long> tenDaysLater = history.snapshot(10 * TrafficHistory.BUCKETS * MINUTE).received();
        assertEquals(3L, sum(tenDaysLater));
    }

    @Test
    public void handlesANegativeMonotonicClockTest() {
        // System.nanoTime() may be negative.
        final TrafficHistory history = new TrafficHistory(-5 * MINUTE - 1L);
        history.add(-5 * MINUTE - 1L, 2L, 0L);
        history.add(-1L, 3L, 0L);
        final List<Long> received = history.snapshot(0L).received();
        assertEquals(0L, last(received));
        assertEquals(3L, received.get(received.size() - 2));
        assertEquals(5L, sum(received));
    }

    private static long last(
            final List<Long> values) {
        return values.get(values.size() - 1);
    }

    private static long sum(
            final List<Long> values) {
        return values.stream().mapToLong(Long::longValue).sum();
    }

}
