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

public final class CounterHistoryTest {

    private static final long MINUTE = TrafficHistory.BUCKET_MILLIS;

    @Test
    public void sumsEachSeriesPerMinuteTest() {
        final CounterHistory history = new CounterHistory(2, 0L);
        history.add(0L, 0, 10L);
        history.add(30_000L, 0, 5L);
        history.add(MINUTE, 1, 3L);
        final CounterHistory.Snapshot snapshot = history.snapshot(2 * MINUTE);
        final List<Long> first = snapshot.series(0);
        assertEquals(TrafficHistory.BUCKETS, first.size());
        assertEquals(ImmutableList.of(15L, 0L, 0L), first.subList(first.size() - 3, first.size()));
        final List<Long> second = snapshot.series(1);

        assertEquals(ImmutableList.of(0L, 3L, 0L), second.subList(second.size() - 3, second.size()));
        assertEquals(15L, snapshot.day(0));
    }

    @Test
    public void totalsOutliveTheDayTest() {
        final CounterHistory history = new CounterHistory(1, 0L);
        history.add(0L, 0, 7L);
        history.add(MINUTE, 0, 1L);
        final CounterHistory.Snapshot snapshot = history.snapshot((TrafficHistory.BUCKETS + 1) * MINUTE);
        assertEquals(0L, snapshot.day(0));
        assertEquals(8L, snapshot.totals().get(0));
    }

}
