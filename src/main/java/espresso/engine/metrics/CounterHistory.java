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
import com.google.common.primitives.Longs;

import javax.annotation.Nullable;
import java.util.List;

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * A few counters over the last 24 hours, in one-minute buckets: like {@link TrafficHistory}, a
 * fixed ring of 1,440 buckets per series, plus each series' total since startup.
 *
 * <p>Times are the event loop's monotonic milliseconds. Confined to the event loop.
 */
public final class CounterHistory {

    private final long[][] counts_;
    private final long[] totals_;

    /**
     * The absolute bucket ({@code now / BUCKET_MILLIS}) the newest slot holds.
     */
    private long newest_;

    /**
     * The buckets oldest first, the last one being the current minute so far.
     *
     * <p>{@code bucketMillis}: each bucket's width. {@code series}: each series' count in each
     * bucket. {@code totals}: each series' count since startup.
     */
    public record Snapshot(
            long bucketMillis,
            List<List<Long>> series,
            @Nullable List<Long> totals) {

        public Snapshot {
            checkNotNull(series, "Series cannot be null.");
        }

        /**
         * One series' buckets, oldest first.
         */
        public List<Long> series(
                final int index) {
            return series.get(index);
        }

        /**
         * One series' count over the last 24 hours.
         */
        public long day(
                final int index) {
            return series.get(index).stream().mapToLong(Long::longValue).sum();
        }

    }

    public CounterHistory(
            final int series,
            final long now) {
        counts_ = new long[series][TrafficHistory.BUCKETS];
        totals_ = new long[series];
        newest_ = Math.floorDiv(now, TrafficHistory.BUCKET_MILLIS);
    }

    public void add(
            final long now,
            final int series,
            final long count) {
        advance(now);
        counts_[series][slot(newest_)] += count;
        totals_[series] += count;
    }

    public Snapshot snapshot(
            final long now) {
        advance(now);
        final ImmutableList.Builder<List<Long>> series = ImmutableList.builderWithExpectedSize(counts_.length);
        for (final long[] counts : counts_) {
            final long[] ordered = new long[TrafficHistory.BUCKETS];
            for (int i = 0; i < TrafficHistory.BUCKETS; i++) {
                ordered[i] = counts[slot(newest_ - TrafficHistory.BUCKETS + 1 + i)];
            }

            series.add(ImmutableList.copyOf(Longs.asList(ordered)));
        }

        return new Snapshot(TrafficHistory.BUCKET_MILLIS, series.build(),
                ImmutableList.copyOf(Longs.asList(totals_)));
    }

    /**
     * Puts back a {@link Snapshot} taken {@code elapsedMinutes} ago, as
     * {@link TrafficHistory#restore} does, with its totals since startup. A snapshot of another
     * number of series is left out.
     */
    public void restore(
            final Snapshot saved,
            final long now,
            final long elapsedMinutes) {
        advance(now);
        final List<List<Long>> series = saved.series();
        if (series == null || series.size() != counts_.length) {
            return;
        }

        for (int i = 0; i < counts_.length; i++) {
            TrafficHistory.restoreInto(counts_[i], newest_, series.get(i), elapsedMinutes);
        }

        if (saved.totals() != null && saved.totals().size() == totals_.length) {
            for (int i = 0; i < totals_.length; i++) {
                totals_[i] = saved.totals().get(i);
            }
        }
    }

    /**
     * Moves the ring forward to {@code now}'s bucket, zeroing every bucket skipped.
     */
    private void advance(
            final long now) {
        final long bucket = Math.floorDiv(now, TrafficHistory.BUCKET_MILLIS);
        if (bucket <= newest_) {
            return;
        }

        final long skipped = Math.min(bucket - newest_, TrafficHistory.BUCKETS);
        for (final long[] counts : counts_) {
            for (long b = bucket - skipped + 1; b <= bucket; b++) {
                counts[slot(b)] = 0L;
            }
        }

        newest_ = bucket;
    }

    private static int slot(
            final long bucket) {
        return (int) Math.floorMod(bucket, (long) TrafficHistory.BUCKETS);
    }

}
