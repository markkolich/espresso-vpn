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

/**
 * A count that goes up and down, such as open connections, over the last 24 hours: each
 * one-minute bucket holds the highest it reached that minute, in a fixed ring of 1,440 buckets
 * like {@link TrafficHistory}'s. A minute in which it didn't change holds the value it had.
 *
 * <p>Times are the event loop's monotonic milliseconds. Confined to the event loop.
 */
public final class GaugeHistory {

    private final long[] peaks_;
    private long current_;

    /**
     * The absolute bucket ({@code now / BUCKET_MILLIS}) the newest slot holds.
     */
    private long newest_;

    /**
     * The buckets oldest first, the last one being the current minute so far.
     *
     * <p>{@code bucketMillis}: each bucket's width. {@code peaks}: the highest value in each
     * bucket. {@code current}: the value now.
     */
    public record Snapshot(
            long bucketMillis,
            @Nullable List<Long> peaks,
            long current) {

    }

    public GaugeHistory(
            final long now) {
        peaks_ = new long[TrafficHistory.BUCKETS];

        newest_ = Math.floorDiv(now, TrafficHistory.BUCKET_MILLIS);
    }

    public void set(
            final long now,
            final long value) {
        advance(now);
        current_ = value;
        final int slot = slot(newest_);
        peaks_[slot] = Math.max(peaks_[slot], value);
    }

    public Snapshot snapshot(
            final long now) {
        advance(now);
        final long[] ordered = new long[TrafficHistory.BUCKETS];
        for (int i = 0; i < TrafficHistory.BUCKETS; i++) {
            ordered[i] = peaks_[slot(newest_ - TrafficHistory.BUCKETS + 1 + i)];
        }

        return new Snapshot(TrafficHistory.BUCKET_MILLIS, ImmutableList.copyOf(Longs.asList(ordered)), current_);
    }

    /**
     * Puts back a {@link Snapshot}'s peaks, taken {@code elapsedMinutes} ago, as
     * {@link TrafficHistory#restore} does. Not its current value: a restart closes every
     * connection, so it starts again from nothing.
     */
    public void restore(
            final Snapshot saved,
            final long now,
            final long elapsedMinutes) {
        advance(now);
        TrafficHistory.restoreInto(peaks_, newest_, saved.peaks(), elapsedMinutes);
    }

    /**
     * Moves the ring forward to {@code now}'s bucket; every bucket skipped starts at the current
     * value, which held through it.
     */
    private void advance(
            final long now) {
        final long bucket = Math.floorDiv(now, TrafficHistory.BUCKET_MILLIS);
        if (bucket <= newest_) {
            return;
        }

        final long skipped = Math.min(bucket - newest_, TrafficHistory.BUCKETS);
        for (long b = bucket - skipped + 1; b <= bucket; b++) {
            peaks_[slot(b)] = current_;
        }

        newest_ = bucket;
    }

    private static int slot(
            final long bucket) {
        return (int) Math.floorMod(bucket, (long) TrafficHistory.BUCKETS);
    }

}
