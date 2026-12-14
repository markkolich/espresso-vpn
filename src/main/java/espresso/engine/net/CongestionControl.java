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

/**
 * The congestion window of a {@link TcpSender} (RFC 5681): slow start, congestion avoidance,
 * fast retransmit on three duplicate ACKs, and NewReno fast recovery (RFC 6582), which resends
 * each hole as a partial ACK reveals it rather than waiting out a timeout per lost segment.
 *
 * <p>The window shrinks back to the initial window after an idle spell longer than the RTO
 * (RFC 5681 4.1): bursty traffic such as a remote desktop, quiet then a screen's worth at once,
 * otherwise left in one burst of hundreds of segments that a Wi-Fi access point or a router's
 * queue drops.
 *
 * <p>Confined to the event loop.
 */
final class CongestionControl {

    /**
     * The largest congestion window: twice the send buffer, which bounds what can be in flight
     * anyway. Uncapped, slow start grew it by a segment per ACK for as long as nothing was lost, and
     * after a couple of GB it wrapped negative and the flow stopped sending for good.
     */
    /* package */ static final int MAX_CWND = 2 * TcpFlow.MAX_SEND_BUFFER;

    private static final int INITIAL_CWND_SEGMENTS = 10;
    private static final int DUP_ACK_THRESHOLD = 3;

    private int cwnd_;
    private int ssthresh_;
    private int dupAcks_;
    // NewReno fast recovery (RFC 6582): while in it, a partial ACK resends the next hole at once
    // rather than waiting out a timeout per lost segment. recover_ is the highest sequence sent
    // when it began.
    private boolean inRecovery_;
    private int recover_;

    /* package */ CongestionControl(
            final int mss) {
        ssthresh_ = Integer.MAX_VALUE;
        cwnd_ = INITIAL_CWND_SEGMENTS * mss;
    }

    /**
     * {@code cwnd} grown by {@code increase}, at most {@link #MAX_CWND}.
     */
    /* package */ static int grownWindow(
            final int cwnd,
            final int increase) {
        return (int) Math.min(MAX_CWND, (long) cwnd + increase);
    }

    /**
     * The congestion window to send with after {@code idleMillis} without sending data: the
     * restart window, at most the initial window, once idle longer than the RTO (RFC 5681 4.1).
     */
    /* package */ static int restartWindow(
            final int cwnd,
            final int initialWindow,
            final long idleMillis,
            final long rto) {
        return idleMillis > rto ? Math.min(cwnd, initialWindow) : cwnd;
    }

    /* package */ int getCwnd() {
        return cwnd_;
    }

    /* package */ int getSsthresh() {
        return ssthresh_;
    }

    /**
     * Restarts the window after {@code idleMillis} without sending data, if that is longer than
     * the RTO (RFC 5681 4.1).
     */
    /* package */ void restartAfterIdle(
            final int mss,
            final long idleMillis,
            final long rto) {
        cwnd_ = restartWindow(cwnd_, INITIAL_CWND_SEGMENTS * mss, idleMillis, rto);
    }

    /**
     * An ACK of new data: {@code acked} bytes, up to {@code ack}.
     *
     * <p>Returns true for a partial ACK in fast recovery, after which the next segment must be
     * resent at once.
     */
    /* package */ boolean onNewAck(
            final int acked,
            final int ack,
            final int mss) {
        final boolean partial = inRecovery_ && seqGt(recover_, ack);
        if (partial) {
            // A partial ACK (RFC 6582 3.2 step 5): the next segment after it was lost too.
            // Resend it now, deflating the window by what was acknowledged.
            cwnd_ = Math.max(mss, cwnd_ - acked + mss);
        } else if (inRecovery_) {
            // A full ACK: recovery is over, carry on at the halved window (step 6).
            inRecovery_ = false;
            cwnd_ = ssthresh_;
        } else {
            final int increase = cwnd_ < ssthresh_ ? Math.min(acked, mss) : Math.max(1, mss * mss / cwnd_);
            cwnd_ = grownWindow(cwnd_, increase);
        }

        dupAcks_ = 0;

        return partial;
    }

    /**
     * A duplicate ACK, with {@code inFlight} bytes outstanding and {@code highestSent} the highest
     * sequence number sent so far.
     *
     * <p>Returns true on the third in a row, the fast retransmit (RFC 5681 3.2): the first
     * unacknowledged segment must be resent at once.
     */
    /* package */ boolean onDuplicateAck(
            final int inFlight,
            final int mss,
            final int highestSent) {
        dupAcks_++;
        if (dupAcks_ == DUP_ACK_THRESHOLD && !inRecovery_) {
            // Fast retransmit (RFC 5681 3.2), and into fast recovery.
            ssthresh_ = Math.max(inFlight / 2, 2 * mss);
            cwnd_ = grownWindow(ssthresh_, DUP_ACK_THRESHOLD * mss);
            inRecovery_ = true;
            recover_ = highestSent;

            return true;
        } else if (inRecovery_) {
            // Each further duplicate means a segment left the network (RFC 5681 3.2 step 4).
            cwnd_ = grownWindow(cwnd_, mss);
        }

        return false;
    }

    /**
     * A retransmission timeout with {@code inFlight} bytes outstanding: back to one segment
     * (RFC 5681 3.1), out of fast recovery.
     */
    /* package */ void onTimeout(
            final int inFlight,
            final int mss) {
        ssthresh_ = Math.max(inFlight / 2, 2 * mss);
        cwnd_ = mss;
        dupAcks_ = 0;
        inRecovery_ = false;
    }

    private static boolean seqGt(
            final int a,
            final int b) {
        return a - b > 0;
    }

}
