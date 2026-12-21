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

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * Every device's traffic together, as rates: the current one (the average over the last
 * {@link #WINDOW_SECONDS} complete seconds), each second of the last minute for the live chart, and
 * the highest such rate in the last 24 hours. Fixed
 * size: a minute of one-second buckets, and the busiest window of each of the last 1,440 minutes.
 * In memory only, so it starts again from zero when the server restarts.
 *
 * <p>Times are the event loop's monotonic milliseconds. Confined to the event loop.
 */
public final class ThroughputMeter {

    public static final int WINDOW_SECONDS = 5;

    /**
     * How many complete seconds {@link #live} returns: a minute for the live chart, and two more
     * for it to slide in from.
     */
    public static final int LIVE_SECONDS = 62;

    private static final long SECOND_MILLIS = 1_000L;
    private static final long MINUTE_SECONDS = 60L;
    private static final int SECONDS = 64;
    private static final int MINUTES = TrafficHistory.BUCKETS;
    private static final long BITS_PER_BYTE = 8L;

    private final long[] secondDown_;
    private final long[] secondUp_;
    private final long[] minutePeakDown_;
    private final long[] minutePeakUp_;

    /**
     * The absolute second ({@code now / 1000}) still being counted, and the absolute minute the
     * newest peak slot holds.
     */
    private long second_;
    private long minute_;

    /**
     * Rates in bits per second.
     *
     * <p>{@code down}: to the devices, over the last {@link #WINDOW_SECONDS} complete seconds.
     * {@code up}: from the devices, likewise. {@code peakDown}: the highest down rate over any such
     * window in the last 24 hours. {@code peakUp}: the highest up rate, likewise.
     */
    public record Snapshot(
            long down,
            long up,
            long peakDown,
            long peakUp) {

    }

    /**
     * Each minute's peak rate of the last 24 hours, oldest first, the minute under way last: what
     * {@link Snapshot#peakDown()} and {@link Snapshot#peakUp()} are the highest of.
     *
     * <p>{@code down}: each minute's peak, bits per second down. {@code up}: each minute's peak up.
     */
    public record Peaks(
            List<Long> down,
            List<Long> up) {

        public Peaks {
            checkNotNull(down, "Down cannot be null.");
            checkNotNull(up, "Up cannot be null.");
        }

    }

    /**
     * Each of the last {@link #LIVE_SECONDS} complete seconds, oldest first, in bits per second.
     *
     * <p>{@code second}: the newest one's number, which goes up by one every second: how far the
     * chart has moved since the last time. {@code down}: to the devices. {@code up}: from the
     * devices.
     */
    public record Live(
            long second,
            List<Long> down,
            List<Long> up) {

        public Live {
            checkNotNull(down, "Down cannot be null.");
            checkNotNull(up, "Up cannot be null.");
        }

    }

    public ThroughputMeter(
            final long now) {
        secondDown_ = new long[SECONDS];
        secondUp_ = new long[SECONDS];
        minutePeakDown_ = new long[MINUTES];
        minutePeakUp_ = new long[MINUTES];

        second_ = Math.floorDiv(now, SECOND_MILLIS);
        minute_ = Math.floorDiv(second_, MINUTE_SECONDS);
    }

    public void add(
            final long now,
            final long down,
            final long up) {
        advance(now);
        final int slot = secondSlot(second_);
        secondDown_[slot] += down;
        secondUp_[slot] += up;
    }

    public Snapshot snapshot(
            final long now) {
        advance(now);
        long peakDown = 0L;
        long peakUp = 0L;
        for (int i = 0; i < MINUTES; i++) {
            peakDown = Math.max(peakDown, minutePeakDown_[i]);
            peakUp = Math.max(peakUp, minutePeakUp_[i]);
        }

        return new Snapshot(windowRate(secondDown_, second_ - 1), windowRate(secondUp_, second_ - 1), peakDown,
                peakUp);
    }

    public Live live(
            final long now) {
        advance(now);
        final ImmutableList.Builder<Long> down = ImmutableList.builderWithExpectedSize(LIVE_SECONDS);
        final ImmutableList.Builder<Long> up = ImmutableList.builderWithExpectedSize(LIVE_SECONDS);
        for (long s = second_ - LIVE_SECONDS; s < second_; s++) {
            down.add(secondDown_[secondSlot(s)] * BITS_PER_BYTE);
            up.add(secondUp_[secondSlot(s)] * BITS_PER_BYTE);
        }

        return new Live(second_ - 1, down.build(), up.build());
    }

    /**
     * Moves to {@code now}'s second. Each second that completes on the way updates its minute's
     * peak with the window ending there; seconds with no traffic are zeroed.
     */
    public Peaks peaks(
            final long now) {
        advance(now);
        final ImmutableList.Builder<Long> down = ImmutableList.builderWithExpectedSize(MINUTES);
        final ImmutableList.Builder<Long> up = ImmutableList.builderWithExpectedSize(MINUTES);
        for (long m = minute_ - MINUTES + 1; m <= minute_; m++) {
            down.add(minutePeakDown_[minuteSlot(m)]);
            up.add(minutePeakUp_[minuteSlot(m)]);
        }

        return new Peaks(down.build(), up.build());
    }

    /**
     * Puts back {@link Peaks} taken {@code elapsedMinutes} ago, as {@link TrafficHistory#restore}
     * does. The live last minute isn't kept.
     */
    public void restore(
            final Peaks saved,
            final long now,
            final long elapsedMinutes) {
        advance(now);
        TrafficHistory.restoreInto(minutePeakDown_, minute_, saved.down(), elapsedMinutes);
        TrafficHistory.restoreInto(minutePeakUp_, minute_, saved.up(), elapsedMinutes);
    }

    private void advance(
            final long now) {
        final long second = Math.floorDiv(now, SECOND_MILLIS);
        if (second <= second_) {
            return;
        }

        if (second - second_ > SECONDS) {
            // Quiet for longer than the ring: no window ending in the gap can beat zero.
            completeSecond(second_);
            Arrays.fill(secondDown_, 0L);
            Arrays.fill(secondUp_, 0L);
            second_ = second;
            advanceMinutes(Math.floorDiv(second, MINUTE_SECONDS));
            return;
        }

        while (second_ < second) {
            completeSecond(second_);
            second_++;
            final int slot = secondSlot(second_);
            secondDown_[slot] = 0L;
            secondUp_[slot] = 0L;
        }
    }

    private void completeSecond(
            final long second) {
        advanceMinutes(Math.floorDiv(second, MINUTE_SECONDS));
        final int slot = minuteSlot(minute_);
        minutePeakDown_[slot] = Math.max(minutePeakDown_[slot], windowRate(secondDown_, second));
        minutePeakUp_[slot] = Math.max(minutePeakUp_[slot], windowRate(secondUp_, second));
    }

    private void advanceMinutes(
            final long minute) {
        if (minute <= minute_) {
            return;
        }

        final long skipped = Math.min(minute - minute_, MINUTES);
        for (long m = minute - skipped + 1; m <= minute; m++) {
            minutePeakDown_[minuteSlot(m)] = 0L;
            minutePeakUp_[minuteSlot(m)] = 0L;
        }

        minute_ = minute;
    }

    /**
     * The average rate, in bits per second, over the {@link #WINDOW_SECONDS} seconds ending with
     * {@code last}.
     */
    private static long windowRate(
            final long[] seconds,
            final long last) {
        long bytes = 0L;
        for (long s = last - WINDOW_SECONDS + 1; s <= last; s++) {
            bytes += seconds[secondSlot(s)];
        }

        return bytes * BITS_PER_BYTE / WINDOW_SECONDS;
    }

    private static int secondSlot(
            final long second) {
        return (int) Math.floorMod(second, (long) SECONDS);
    }

    private static int minuteSlot(
            final long minute) {
        return (int) Math.floorMod(minute, (long) MINUTES);
    }

}
