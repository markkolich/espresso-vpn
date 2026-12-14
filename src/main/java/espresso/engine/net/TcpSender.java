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

import espresso.engine.crypto.Bytes;
import espresso.engine.loop.Scheduler.Cancellable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The sending half of a {@link TcpFlow}, toward the client: a small but real TCP sender. It keeps
 * sent bytes until they are acknowledged, retransmits on timeout ({@link RetransmitTimer}) and on
 * three duplicate ACKs, and limits what is in flight to the client's window and a congestion
 * window ({@link CongestionControl}), paced over the round trip ({@link Pacer}). Its round trips,
 * the handshake's and those timed for the RTO, go to the client's {@link NetStack.Meter} as the
 * device's latency, and how many data segments it sent, and how many again, as its loss.
 *
 * <p>Confined to the event loop.
 */
final class TcpSender {

    private static final Logger LOG = LoggerFactory.getLogger(TcpSender.class);

    /**
     * RFC 9293's default MSS, which every host must accept. It is also the floor for a client's
     * MSS option: a tiny MSS (Linux's CVE-2019-11479) would make the server send, and encrypt,
     * a packet for every few bytes of a download, starving every other client of the event loop.
     */
    private static final int DEFAULT_CLIENT_MSS = 536;
    private static final int MAX_WINDOW_SCALE = 14;
    private static final int MAX_RETRANSMITS = 12;
    private static final long NOT_ARMED = Long.MIN_VALUE;
    private static final long NANOS_PER_MICRO = 1_000L;
    private static final long NANOS_PER_MILLI = 1_000_000L;

    private final TcpFlow flow_;
    private final ClientSegments segments_;
    private final FlowManager stack_;
    private final FlowKey key_;
    private final NetStack.Meter meter_;
    private final SendBuffer sendBuffer_;
    private final RetransmitTimer timer_;
    private final CongestionControl congestion_;

    // The send buffer holds the bytes from sndUna onwards.
    private final int iss_;
    private int sndUna_;
    private int sndNxt_;
    // The highest sequence number sent so far: sndNxt goes back on a retransmission timeout.
    private int sndMax_;
    private int clientWindow_;

    // The client's Window Scale shift (RFC 7323); 0 unless it offered the option.
    private final int clientWindowScale_;
    private final int mss_;
    private boolean finSent_;
    // Whether a FIN ever went: finSent_ is cleared when a timeout rewinds, finSeq_ is not.
    private boolean finEverSent_;
    private int finSeq_;
    private boolean finAcked_;

    private final Pacer pacer_;
    private Cancellable pacingTimer_;
    private long lastDataSentAt_;
    private int retransmits_;

    // For the live connections view.
    private long segmentsSent_;
    private long segmentsRetransmitted_;

    /* package */ TcpSender(
            final TcpFlow flow,
            final ClientSegments segments,
            final FlowManager stack,
            final FlowKey key,
            final SendBuffer sendBuffer,
            final NetStack.Meter meter,
            final TcpSegment syn) {
        pacer_ = new Pacer();
        lastDataSentAt_ = NOT_ARMED;

        flow_ = flow;
        segments_ = segments;
        stack_ = stack;
        key_ = key;
        meter_ = meter;
        sendBuffer_ = sendBuffer;
        timer_ = new RetransmitTimer(stack, this::onRetransmitTimeout);
        // A SYN's window is never scaled.
        clientWindow_ = syn.window();
        clientWindowScale_ = syn.windowScale() >= 0 ? Math.min(syn.windowScale(), MAX_WINDOW_SCALE) : 0;
        mss_ = Math.min(Math.max(syn.mss(), DEFAULT_CLIENT_MSS), stack.getMss());
        congestion_ = new CongestionControl(mss_);
        iss_ = Bytes.randomInt();
        sndUna_ = iss_;
        sndNxt_ = iss_ + 1;
        sndMax_ = sndNxt_;
    }

    /* package */ long getSegmentsSent() {
        return segmentsSent_;
    }

    /* package */ long getSegmentsRetransmitted() {
        return segmentsRetransmitted_;
    }

    /* package */ long getLowestRttMicros() {
        return timer_.getLowestRttMicros();
    }

    /* package */ boolean isFinAcked() {
        return finAcked_;
    }

    /**
     * The ACK that completes the handshake, in SYN_RECEIVED: true if it acknowledges our SYN-ACK.
     */
    /* package */ boolean onHandshakeAck(
            final TcpSegment segment) {
        final int ack = segment.acknowledgment();
        if (ack != iss_ + 1) {
            return false;
        }

        if (timer_.isSynAckTimed()) {
            roundTrip(timer_.getSynAckSentNanos());
        }

        sndUna_ = ack;
        retransmits_ = 0;
        timer_.cancel();
        clientWindow_ = clientWindow(segment);

        return true;
    }

    /**
     * An ACK once established: takes what it acknowledges, and sends what the windows then allow.
     * Returns false if it acknowledges data never sent, which is answered with an ACK, no more.
     */
    /* package */ boolean onAck(
            final TcpSegment segment) {
        final int ack = segment.acknowledgment();
        if (seqGt(ack, highestSent())) {
            // Acknowledges data we never sent. Not sndNxt_: after a timeout rewinds it, the client
            // may acknowledge, at once, everything it had already received past the hole.
            sendAck();
            return false;
        }

        if (seqGt(ack, sndUna_)) {
            onNewAck(ack);
        } else if (isDuplicateAck(segment, ack)
                && congestion_.onDuplicateAck(sndNxt_ - sndUna_, mss_, highestSent())) {
            // The third duplicate in a row: fast retransmit (RFC 5681 3.2).
            retransmitFirst();
        }

        clientWindow_ = clientWindow(segment);
        trySend();

        return true;
    }

    /* package */ void trySend() {
        if (!flow_.isEstablished()) {
            return;
        }

        if (finSent_) {
            return;
        }

        int inFlight = sndNxt_ - sndUna_;
        int unsent = sendBuffer_.readableBytes() - inFlight;
        if (inFlight == 0 && unsent > 0) {
            restartAfterIdle();
        }

        final int window = Math.min(clientWindow_, congestion_.getCwnd());

        if (isZeroWindowProbe(unsent)) {
            // Zero window probe: one byte, retransmitted with backoff until the window opens. Not
            // counted as loss: the client is slow, not its link.
            sendData(1, inFlight);
            timer_.arm();
            return;
        }

        int segments = 0;
        int retransmitted = 0;
        long credit = pacer_.available(stack_.nanoTime(), congestion_.getCwnd(), congestion_.getSsthresh(),
                timer_.getSrttMicros(), mss_);
        while (unsent > 0 && inFlight < window && credit > 0L) {
            final int length = Math.min(Math.min(mss_, unsent), window - inFlight);
            if (sendData(length, inFlight)) {
                retransmitted++;
            }

            segments++;
            inFlight += length;
            unsent -= length;
            credit -= length;
            pacer_.sent(length);
        }

        countSent(segments, retransmitted);
        if (unsent > 0 && inFlight < window && credit <= 0L) {
            schedulePacing();
        }

        maybeSendFin(unsent);

        if (sndNxt_ != sndUna_ && !timer_.isArmed()) {
            timer_.arm();
        }
    }

    /* package */ void armRetransmitTimer() {
        timer_.arm();
    }

    /**
     * Stops sending: no more retransmissions or paced segments.
     */
    /* package */ void stop() {
        timer_.stop();
        cancelPacing();
    }

    /* package */ void sendSynAck() {
        timer_.synAckSent();
        segments_.sendSynAck(iss_);
    }

    /* package */ void sendAck() {
        segments_.send(sndNxt_, TcpSegment.ACK, new byte[0]);
    }

    /**
     * Resets the connection toward the client.
     */
    /* package */ void sendReset() {
        segments_.send(sndNxt_, TcpSegment.RST | TcpSegment.ACK, new byte[0]);
    }

    private void onNewAck(
            final int ack) {
        int acked = ack - sndUna_;
        if (finEverSent_ && ack == finSeq_ + 1) {
            finAcked_ = true;
            finSent_ = true;
            acked--;
        }

        sendBuffer_.acknowledge(acked);
        sndUna_ = ack;
        if (seqGt(sndUna_, sndNxt_)) {
            // The client already had it: carry on from there instead of resending it.
            sndNxt_ = sndUna_;
        }

        if (timer_.isTimedBy(ack)) {
            roundTrip(timer_.sampleTimed());
        }

        if (congestion_.onNewAck(acked, ack, mss_)) {
            retransmitFirst();
        }

        if (retransmits_ > 0) {
            // The path delivers again: drop the timeouts' exponential backoff, as Linux does,
            // rather than keep it until a fresh sample (only new data is timed, and after a
            // burst of losses most of what goes is resent). Kept, a timeout that had backed
            // off to most of a minute made the flow's next loss stall it for that long.
            timer_.resetBackoff();
        }

        retransmits_ = 0;
        timer_.cancel();
        if (sndNxt_ != sndUna_) {
            timer_.arm();
        }
    }

    /**
     * Whether an ACK that acknowledges nothing new is a duplicate (RFC 5681 2): no data, no FIN,
     * no window change, with data outstanding.
     */
    private boolean isDuplicateAck(
            final TcpSegment segment,
            final int ack) {
        return ack == sndUna_ && isBare(segment) && sndNxt_ != sndUna_ && clientWindow(segment) == clientWindow_;
    }

    private static boolean isBare(
            final TcpSegment segment) {
        return segment.payload().length == 0 && !segment.has(TcpSegment.FIN);
    }

    /**
     * The client's receive window in bytes: the segment's window field, scaled.
     */
    private int clientWindow(
            final TcpSegment segment) {
        return segment.window() << clientWindowScale_;
    }

    /**
     * With nothing in flight and data to send, restarts the congestion window if the flow has
     * been idle since it last sent data.
     */
    private void restartAfterIdle() {
        if (lastDataSentAt_ != NOT_ARMED) {
            congestion_.restartAfterIdle(mss_, stack_.now() - lastDataSentAt_, timer_.getRto());
        }
    }

    private boolean isZeroWindowProbe(
            final int unsent) {
        return clientWindow_ == 0 && unsent > 0 && sndNxt_ == sndUna_;
    }

    private void countSent(
            final int segments,
            final int retransmitted) {
        if (segments > 0) {
            segmentsSent_ += segments;
            segmentsRetransmitted_ += retransmitted;
            meter_.segments(segments, retransmitted);
            lastDataSentAt_ = stack_.now();
        }
    }

    private void maybeSendFin(
            final int unsent) {
        if (flow_.isUpstreamEof() && unsent == 0) {
            finSeq_ = sndNxt_;
            finEverSent_ = true;
            segments_.send(sndNxt_, TcpSegment.FIN | TcpSegment.ACK, new byte[0]);
            sndNxt_++;
            finSent_ = true;
        }
    }

    /**
     * Sends {@code length} bytes from the send buffer.
     *
     * <p>Returns true if this resends data sent before, after a retransmission timeout.
     */
    private boolean sendData(
            final int length,
            final int offsetFromUna) {
        final int seq = sndUna_ + offsetFromUna;
        final boolean retransmission = seqGt(sndMax_, seq);
        // Only new data is timed: the ACK of a retransmission can't say which copy arrived
        // (Karn's algorithm, RFC 6298 3).
        if (!retransmission) {
            timer_.time(seq);
        }

        // Straight from the send buffer into the packet: no intermediate copy.
        segments_.sendData(seq, length,
                (packet, offset) -> sendBuffer_.getBytes(offsetFromUna, packet, offset, length));
        if (seqGt(seq + length, sndNxt_)) {
            sndNxt_ = seq + length;
        }

        if (seqGt(seq + length, sndMax_)) {
            sndMax_ = seq + length;
        }

        return retransmission;
    }

    private void retransmitFirst() {
        timer_.stopTiming();
        final int buffered = sendBuffer_.readableBytes();
        if (buffered > 0) {
            final byte[] payload = new byte[Math.min(mss_, buffered)];
            sendBuffer_.getBytes(0, payload, 0, payload.length);
            segments_.send(sndUna_, TcpSegment.ACK | TcpSegment.PSH, payload);
            segmentsSent_++;
            segmentsRetransmitted_++;

            meter_.segments(1, 1);
        } else if (finSent_ && !finAcked_) {
            segments_.send(finSeq_, TcpSegment.FIN | TcpSegment.ACK, new byte[0]);
        }
    }

    private void onRetransmitTimeout() {
        if (flow_.isClosed() || sndNxt_ == sndUna_) {
            return;
        }

        if (++retransmits_ > MAX_RETRANSMITS) {
            LOG.debug("{}: client stopped acknowledging; aborting", key_);
            sendReset();
            flow_.close(true);
            return;
        }

        timer_.backOff();
        if (flow_.isSynReceived()) {
            sendSynAck();
            timer_.arm();
            return;
        }

        // Go back to the oldest unacknowledged byte and resend one segment from there; the
        // window then reopens as ACKs arrive (RFC 6298 5.4, RFC 5681 3.1). A FIN that was
        // outstanding is resent after the data, at the same sequence number.
        congestion_.onTimeout(sndNxt_ - sndUna_, mss_);
        timer_.stopTiming();
        sndNxt_ = sndUna_;
        finSent_ = false;
        trySend();
    }

    /**
     * The highest sequence number sent so far, data or FIN: sndNxt_ moves back when a timeout
     * rewinds it, sndMax_ and the FIN do not.
     */
    private int highestSent() {
        int highest = seqGt(sndMax_, sndNxt_) ? sndMax_ : sndNxt_;
        if (finEverSent_ && seqGt(finSeq_ + 1, highest)) {
            highest = finSeq_ + 1;
        }

        return highest;
    }

    /**
     * Sends again once the pacer has credit for a segment: in a millisecond or more, the event
     * loop's timer resolution.
     */
    private void schedulePacing() {
        if (pacingTimer_ != null) {
            return;
        }

        final long delayMillis = Math.max(1L, (pacer_.delayNanos(mss_) + NANOS_PER_MILLI - 1) / NANOS_PER_MILLI);
        pacingTimer_ = stack_.schedule(delayMillis, () -> {
            pacingTimer_ = null;
            trySend();
        });
    }

    private void cancelPacing() {
        if (pacingTimer_ != null) {
            pacingTimer_.cancel();
            pacingTimer_ = null;
        }
    }

    private void roundTrip(
            final long sentNanos) {
        final long micros = (stack_.nanoTime() - sentNanos) / NANOS_PER_MICRO;
        timer_.roundTrip(micros);
        meter_.roundTrip(micros);
    }

    private static boolean seqGt(
            final int a,
            final int b) {
        return a - b > 0;
    }

}
