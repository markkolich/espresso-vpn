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

import java.util.Arrays;
import java.util.List;
import java.util.OptionalLong;

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * One client's round-trip times over the last 24 hours: the lowest TCP round trip to the device
 * in each minute, in a fixed ring of 1,440 one-minute buckets like {@link TrafficHistory}'s.
 *
 * <p>The lowest, not the average: a device that delays its ACKs, or a busy download queued
 * behind itself, inflates single samples, while each minute's best reflects the path itself,
 * the cellular or Wi-Fi link plus this host.
 *
 * <p>Times are the event loop's monotonic milliseconds; round trips are in microseconds.
 * Confined to the event loop.
 */
public final class LatencyHistory {

    /**
     * A bucket with no round trip measured: the device sent no TCP traffic that minute.
     */
    public static final long NONE = -1L;

    private final long[] lowest_;

    /**
     * The absolute bucket ({@code now / BUCKET_MILLIS}) the newest slot holds.
     */
    private long newest_;

    /**
     * The buckets oldest first, the last one being the current minute so far.
     *
     * <p>{@code bucketMillis}: each bucket's width. {@code lowestMicros}: the lowest round trip
     * measured in each bucket, in microseconds, or {@link #NONE}.
     */
    public record Snapshot(
            long bucketMillis,
            List<Long> lowestMicros) {

        public Snapshot {
            checkNotNull(lowestMicros, "Lowest micros cannot be null.");
        }

        /**
         * The lowest round trip in the newest {@code minutes} buckets, if any was measured.
         */
        public OptionalLong recent(
                final int minutes) {
            return lowestMicros.subList(Math.max(0, lowestMicros.size() - minutes), lowestMicros.size()).stream()
                    .mapToLong(Long::longValue)
                    .filter(micros -> micros != NONE)
                    .min();
        }

    }

    public LatencyHistory(
            final long now) {
        lowest_ = new long[TrafficHistory.BUCKETS];

        Arrays.fill(lowest_, NONE);
        newest_ = Math.floorDiv(now, TrafficHistory.BUCKET_MILLIS);
    }

    public void add(
            final long now,
            final long micros) {
        advance(now);
        final int slot = slot(newest_);
        if (lowest_[slot] == NONE || micros < lowest_[slot]) {
            lowest_[slot] = Math.max(0L, micros);
        }
    }

    public Snapshot snapshot(
            final long now) {
        advance(now);
        final ImmutableList.Builder<Long> lowest = ImmutableList.builderWithExpectedSize(TrafficHistory.BUCKETS);
        for (long bucket = newest_ - TrafficHistory.BUCKETS + 1; bucket <= newest_; bucket++) {
            lowest.add(lowest_[slot(bucket)]);
        }

        return new Snapshot(TrafficHistory.BUCKET_MILLIS, lowest.build());
    }

    /**
     * Puts back a {@link Snapshot} taken {@code elapsedMinutes} ago, as
     * {@link TrafficHistory#restore} does.
     */
    public void restore(
            final Snapshot saved,
            final long now,
            final long elapsedMinutes) {
        advance(now);
        TrafficHistory.restoreInto(lowest_, newest_, saved.lowestMicros(), elapsedMinutes);
    }

    /**
     * Moves the ring forward to {@code now}'s bucket, emptying every bucket skipped.
     */
    private void advance(
            final long now) {
        final long bucket = Math.floorDiv(now, TrafficHistory.BUCKET_MILLIS);
        if (bucket <= newest_) {
            return;
        }

        final long skipped = Math.min(bucket - newest_, TrafficHistory.BUCKETS);
        for (long b = bucket - skipped + 1; b <= bucket; b++) {
            lowest_[slot(b)] = NONE;
        }

        newest_ = bucket;
    }

    private static int slot(
            final long bucket) {
        return (int) Math.floorMod(bucket, (long) TrafficHistory.BUCKETS);
    }

}
