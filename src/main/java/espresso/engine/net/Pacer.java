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

package espresso.engine.net;

import espresso.engine.loop.Scheduler.Cancellable;

/**
 * Paces a TCP sender toward its client, as Linux does: rather than send a whole congestion
 * window at once, at the server's line rate, it spreads the window over the round trip. A burst
 * of hundreds of segments in a millisecond overflows a Wi-Fi access point's or a router's queue
 * and loses many at once; paced, the same window arrives as a steady stream.
 *
 * <p>The rate is the window over the smoothed round trip, times 2 in slow start (so the window
 * can still double each round trip) and 1.2 in congestion avoidance. Credit accrues at that rate
 * up to {@link #QUANTUM_NANOS} of data (at least {@link #MIN_BURST_SEGMENTS} segments): a sender
 * woken late by its timer still sends at the rate, in bursts of at most that much. Before the
 * first round-trip sample there is no rate, and the initial window goes unpaced. A sender out of
 * credit asks to be woken once it has some again ({@link #resumeWhenDue}).
 *
 * <p>Confined to its flow's event loop.
 */
final class Pacer {

    /**
     * The longest burst, as time at the pacing rate: 2 ms, so a timer that fires each
     * millisecond keeps up.
     */
    /* package */ static final long QUANTUM_NANOS = 2_000_000L;

    /* package */ static final int MIN_BURST_SEGMENTS = 2;

    private static final double SLOW_START_GAIN = 2.0;
    private static final double CONGESTION_AVOIDANCE_GAIN = 1.2;
    private static final double NANOS_PER_MICRO = 1_000.0;
    private static final long NANOS_PER_MILLI = 1_000_000L;
    private static final long NEVER = Long.MIN_VALUE;

    private double rate_;
    private double credit_;
    private long stampNanos_;
    private Cancellable timer_;

    /* package */ Pacer() {
        stampNanos_ = NEVER;
    }

    /**
     * What may be sent now, in bytes: zero or less to wait. Unbounded before the first
     * round-trip sample.
     *
     * <p>{@code nowNanos}: the monotonic clock. {@code cwnd}: the congestion window, in bytes.
     * {@code ssthresh}: the slow start threshold, in bytes. {@code srttMicros}: the smoothed round
     * trip, or zero or less if not yet sampled. {@code mss}: the segment size.
     */
    /* package */ long available(
            final long nowNanos,
            final int cwnd,
            final int ssthresh,
            final long srttMicros,
            final int mss) {
        if (srttMicros <= 0L) {
            rate_ = 0.0;
            return Long.MAX_VALUE;
        }

        rate_ = (cwnd < ssthresh ? SLOW_START_GAIN : CONGESTION_AVOIDANCE_GAIN) * cwnd
                / (srttMicros * NANOS_PER_MICRO);
        final double cap = Math.max((double) MIN_BURST_SEGMENTS * mss, rate_ * QUANTUM_NANOS);
        credit_ = stampNanos_ == NEVER ? cap : Math.min(cap, credit_ + rate_ * (nowNanos - stampNanos_));
        stampNanos_ = nowNanos;

        return (long) credit_;
    }

    /**
     * Spends credit on bytes just sent.
     */
    /* package */ void sent(
            final int bytes) {
        credit_ -= bytes;
    }

    /**
     * How long until another segment of {@code mss} bytes may go, in nanoseconds.
     */
    /* package */ long delayNanos(
            final int mss) {
        if (rate_ <= 0.0 || credit_ >= mss) {
            return 0L;
        }

        return (long) Math.ceil((mss - credit_) / rate_);
    }

    /**
     * Runs {@code resume} on {@code stack}'s loop once there is credit for a segment of {@code mss}
     * bytes: in a millisecond or more, the event loop's timer resolution. Does nothing while a
     * wake-up is already due.
     */
    /* package */ void resumeWhenDue(
            final FlowManager stack,
            final int mss,
            final Runnable resume) {
        if (timer_ != null) {
            return;
        }

        final long delayMillis = Math.max(1L, (delayNanos(mss) + NANOS_PER_MILLI - 1) / NANOS_PER_MILLI);
        timer_ = stack.schedule(delayMillis, () -> {
            timer_ = null;
            resume.run();
        });
    }

    /**
     * Cancels a wake-up that is due, if any.
     */
    /* package */ void cancel() {
        if (timer_ != null) {
            timer_.cancel();
            timer_ = null;
        }
    }

}
