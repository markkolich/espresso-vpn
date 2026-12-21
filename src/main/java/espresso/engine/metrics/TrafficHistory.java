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

import java.util.List;

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * One client's traffic over the last 24 hours, in one-minute buckets: a fixed ring of 1,440
 * buckets per direction, so it never grows, and nothing survives a restart.
 *
 * <p>Times are the event loop's monotonic milliseconds. Confined to the event loop.
 */
public final class TrafficHistory {

    public static final long BUCKET_MILLIS = 60_000L;
    public static final int BUCKETS = 24 * 60;

    private final long[] received_;
    private final long[] sent_;

    /**
     * The absolute bucket ({@code now / BUCKET_MILLIS}) the newest slot holds.
     */
    private long newest_;

    /**
     * The buckets oldest first, the last one being the current minute so far.
     *
     * <p>{@code bucketMillis}: each bucket's width. {@code received}: bytes received from the
     * client in each bucket. {@code sent}: bytes sent to the client in each bucket.
     */
    public record Snapshot(
            long bucketMillis,
            List<Long> received,
            List<Long> sent) {

        public Snapshot {
            checkNotNull(received, "Received cannot be null.");
            checkNotNull(sent, "Sent cannot be null.");
        }

    }

    public TrafficHistory(
            final long now) {
        received_ = new long[BUCKETS];
        sent_ = new long[BUCKETS];

        newest_ = Math.floorDiv(now, BUCKET_MILLIS);
    }

    public void add(
            final long now,
            final long received,
            final long sent) {
        advance(now);
        final int slot = slot(newest_);
        received_[slot] += received;
        sent_[slot] += sent;
    }

    public Snapshot snapshot(
            final long now) {
        advance(now);
        final ImmutableList.Builder<Long> received = ImmutableList.builderWithExpectedSize(BUCKETS);
        final ImmutableList.Builder<Long> sent = ImmutableList.builderWithExpectedSize(BUCKETS);
        for (long bucket = newest_ - BUCKETS + 1; bucket <= newest_; bucket++) {
            received.add(received_[slot(bucket)]);
            sent.add(sent_[slot(bucket)]);
        }

        return new Snapshot(BUCKET_MILLIS, received.build(), sent.build());
    }

    /**
     * Puts back a {@link Snapshot} taken {@code elapsedMinutes} ago (by the wall clock: the
     * monotonic one starts again with the process), each minute that much further back, and
     * what's now older than 24 hours left out.
     */
    public void restore(
            final Snapshot saved,
            final long now,
            final long elapsedMinutes) {
        advance(now);
        restoreInto(received_, newest_, saved.received(), elapsedMinutes);
        restoreInto(sent_, newest_, saved.sent(), elapsedMinutes);
    }

    /**
     * Puts {@code values}, a day of buckets oldest first as a snapshot gives them, into
     * {@code ring}, whose newest bucket is {@code newest}, moved on by {@code elapsedBuckets}.
     * Values of any other length are left out.
     */
    /* package */ static void restoreInto(
            final long[] ring,
            final long newest,
            final List<Long> values,
            final long elapsedBuckets) {
        if (values == null || values.size() != BUCKETS || ring.length != BUCKETS) {
            return;
        }

        for (int i = 0; i < BUCKETS; i++) {
            final long bucket = newest - elapsedBuckets - (BUCKETS - 1 - i);
            if (bucket > newest - BUCKETS && bucket <= newest) {
                ring[slot(bucket)] = values.get(i);
            }
        }
    }

    /**
     * Moves the ring forward to {@code now}'s bucket, zeroing every bucket skipped.
     */
    private void advance(
            final long now) {
        final long bucket = Math.floorDiv(now, BUCKET_MILLIS);
        if (bucket <= newest_) {
            return;
        }

        final long skipped = Math.min(bucket - newest_, BUCKETS);
        for (long b = bucket - skipped + 1; b <= bucket; b++) {
            received_[slot(b)] = 0L;
            sent_[slot(b)] = 0L;
        }

        newest_ = bucket;
    }

    private static int slot(
            final long bucket) {
        return (int) Math.floorMod(bucket, (long) BUCKETS);
    }

}
