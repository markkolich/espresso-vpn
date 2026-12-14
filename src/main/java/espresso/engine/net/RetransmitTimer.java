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

package espresso.engine.net;

import espresso.engine.loop.Scheduler.Cancellable;

/**
 * The retransmission timer of a {@link TcpSender} (RFC 6298): the one segment being timed at a
 * time (Karn's algorithm), the smoothed round trip and its variance, the RTO they give, with
 * exponential backoff, and the timer itself. It also keeps the round trip in microseconds, for
 * pacing and the live connections view.
 *
 * <p>The timer is lazy: arming it on every ACK only moves the deadline, and the one scheduled
 * task re-arms itself if the deadline moved. Scheduling and cancelling a task per ACK was a
 * measurable cost on the event loop.
 *
 * <p>Confined to the event loop.
 */
final class RetransmitTimer {

    private static final long INITIAL_RTO_MILLIS = 1_000L;
    private static final long MIN_RTO_MILLIS = 200L;
    private static final long MAX_RTO_MILLIS = 60_000L;
    private static final long NOT_ARMED = Long.MIN_VALUE;

    private final FlowManager stack_;
    // What to do when the deadline passes with the timer still armed.
    private final Runnable onTimeout_;

    private long rto_;
    private long srtt_;
    private long rttvar_;
    private boolean timing_;
    private int timedSeq_;
    private long timedAt_;
    private long timedAtNanos_;
    // The handshake's round trip counts only if the SYN-ACK went once (Karn's algorithm).
    private int synAcksSent_;
    private long synAckSentNanos_;
    // The smoothed round trip in microseconds, for pacing: srtt_ is whole milliseconds, and a
    // round trip over home Wi-Fi is a few.
    private long srttMicros_;
    private long lowestRttMicros_;
    private Cancellable retransmitTimer_;
    private long retransmitTimerAt_;
    private long retransmitDeadline_;

    /* package */ RetransmitTimer(
            final FlowManager stack,
            final Runnable onTimeout) {
        rto_ = INITIAL_RTO_MILLIS;
        srtt_ = -1L;
        srttMicros_ = -1L;
        lowestRttMicros_ = -1L;
        retransmitDeadline_ = NOT_ARMED;

        stack_ = stack;
        onTimeout_ = onTimeout;
    }

    /* package */ long getRto() {
        return rto_;
    }

    /* package */ boolean isArmed() {
        return retransmitDeadline_ != NOT_ARMED;
    }

    /* package */ long getSrttMicros() {
        return srttMicros_;
    }

    /* package */ long getLowestRttMicros() {
        return lowestRttMicros_;
    }

    /**
     * Times the segment ending just before {@code seq}, sent now, unless one is being timed
     * already. Only new data is timed: the ACK of a retransmission can't say which copy arrived
     * (Karn's algorithm, RFC 6298 3).
     */
    /* package */ void time(
            final int seq) {
        if (!timing_) {
            timing_ = true;
            timedSeq_ = seq;
            timedAt_ = stack_.now();
            timedAtNanos_ = stack_.nanoTime();
        }
    }

    /**
     * Times the SYN-ACK, sent now, if it is the first.
     */
    /* package */ void synAckSent() {
        if (synAcksSent_++ == 0) {
            synAckSentNanos_ = stack_.nanoTime();
        }
    }

    /**
     * Whether the handshake's round trip can be timed: the SYN-ACK went once.
     */
    /* package */ boolean isSynAckTimed() {
        return synAcksSent_ == 1;
    }

    /* package */ long getSynAckSentNanos() {
        return synAckSentNanos_;
    }

    /**
     * Stops timing: what was timed is being resent.
     */
    /* package */ void stopTiming() {
        timing_ = false;
    }

    /**
     * Whether {@code ack} acknowledges the segment being timed.
     */
    /* package */ boolean isTimedBy(
            final int ack) {
        return timing_ && seqGt(ack, timedSeq_);
    }

    /**
     * Takes the timed segment's round trip into the estimates, once {@link #isTimedBy} its ACK.
     *
     * <p>Returns when it was sent, on the monotonic clock.
     */
    /* package */ long sampleTimed() {
        sampleRtt(stack_.now() - timedAt_);
        timing_ = false;

        return timedAtNanos_;
    }

    /**
     * Takes a round trip, in microseconds, into the smoothed and lowest round trips.
     */
    /* package */ void roundTrip(
            final long micros) {
        srttMicros_ = srttMicros_ < 0L ? micros : (7 * srttMicros_ + micros) / 8;
        if (lowestRttMicros_ < 0L || micros < lowestRttMicros_) {
            lowestRttMicros_ = micros;
        }
    }

    /**
     * Doubles the RTO after a timeout (RFC 6298 5.5), up to its maximum.
     */
    /* package */ void backOff() {
        rto_ = Math.min(rto_ * 2, MAX_RTO_MILLIS);
    }

    /**
     * Drops the timeouts' exponential backoff: the RTO from the estimates again.
     */
    /* package */ void resetBackoff() {
        rto_ = rtoFromEstimates();
    }

    /* package */ void arm() {
        retransmitDeadline_ = stack_.now() + rto_;
        if (retransmitTimer_ == null) {
            scheduleRetransmitCheck(rto_);
        } else if (retransmitDeadline_ < retransmitTimerAt_) {
            // The RTO shrank: the pending check would fire too late.
            retransmitTimer_.cancel();
            scheduleRetransmitCheck(rto_);
        }
    }

    /**
     * Disarms the timer; the pending check, if any, then finds nothing to do.
     */
    /* package */ void cancel() {
        retransmitDeadline_ = NOT_ARMED;
    }

    /* package */ void stop() {
        cancel();
        if (retransmitTimer_ != null) {
            retransmitTimer_.cancel();
            retransmitTimer_ = null;
        }
    }

    /**
     * Takes a round-trip sample, in milliseconds, into the estimates and the RTO.
     */
    private void sampleRtt(
            final long rtt) {
        // RFC 6298 2.2 and 2.3.
        if (srtt_ < 0L) {
            srtt_ = rtt;
            rttvar_ = rtt / 2;
        } else {
            rttvar_ = (3 * rttvar_ + Math.abs(srtt_ - rtt)) / 4;
            srtt_ = (7 * srtt_ + rtt) / 8;
        }

        rto_ = rtoFromEstimates();
    }

    /**
     * The RTO from the smoothed round trip and its variance (RFC 6298 2.3), or the initial RTO
     * before the first sample.
     */
    private long rtoFromEstimates() {
        if (srtt_ < 0L) {
            return INITIAL_RTO_MILLIS;
        }

        return Math.min(MAX_RTO_MILLIS, Math.max(MIN_RTO_MILLIS, srtt_ + Math.max(1L, 4 * rttvar_)));
    }

    private void onRetransmitTimer() {
        retransmitTimer_ = null;
        if (retransmitDeadline_ == NOT_ARMED) {
            return;
        }

        final long remaining = retransmitDeadline_ - stack_.now();
        if (remaining > 0L) {
            scheduleRetransmitCheck(remaining);
            return;
        }

        retransmitDeadline_ = NOT_ARMED;
        onTimeout_.run();
    }

    private void scheduleRetransmitCheck(
            final long delayMillis) {
        retransmitTimerAt_ = stack_.now() + delayMillis;
        retransmitTimer_ = stack_.schedule(delayMillis, this::onRetransmitTimer);
    }

    private static boolean seqGt(
            final int a,
            final int b) {
        return a - b > 0;
    }

}
