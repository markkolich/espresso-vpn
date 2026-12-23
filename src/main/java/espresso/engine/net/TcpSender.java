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

import espresso.engine.crypto.Bytes;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The sending half of a {@link TcpFlow}, toward the client: a small but real TCP sender. It keeps
 * sent bytes until they are acknowledged, retransmits on timeout ({@link RetransmitTimer}) and on
 * three duplicate ACKs, and limits what is in flight to the client's window and a congestion
 * window ({@link CongestionControl}), paced over the round trip ({@link Pacer}), keeping its place
 * in the sequence space in a {@link SendSequence}. Its round trips,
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

    private final TcpFlow flow_;
    private final ClientSegments segments_;
    private final FlowManager stack_;
    private final FlowKey key_;
    private final NetStack.Meter meter_;
    private final SendBuffer sendBuffer_;
    private final RetransmitTimer timer_;
    private final CongestionControl congestion_;
    private final SendSequence seq_;
    private int clientWindow_;

    // The client's Window Scale shift (RFC 7323); 0 unless it offered the option.
    private final int clientWindowScale_;
    private final int mss_;

    private final Pacer pacer_;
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
        seq_ = new SendSequence(Bytes.randomInt());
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
        return seq_.isFinAcked();
    }

    /**
     * The ACK that completes the handshake, in SYN_RECEIVED: true if it acknowledges our SYN-ACK.
     */
    /* package */ boolean onHandshakeAck(
            final TcpSegment segment) {
        final int ack = segment.acknowledgment();
        if (ack != seq_.iss() + 1) {
            return false;
        }

        if (timer_.isSynAckTimed()) {
            roundTrip(timer_.getSynAckSentNanos());
        }

        seq_.acknowledgeSyn(ack);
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
        if (TcpSegment.seqGt(ack, seq_.highestSent())) {
            // Acknowledges data we never sent. Not nxt(): after a timeout rewinds it, the client
            // may acknowledge, at once, everything it had already received past the hole.
            sendAck();
            return false;
        }

        if (TcpSegment.seqGt(ack, seq_.una())) {
            onNewAck(ack);
        } else if (isDuplicateAck(segment, ack)
                && congestion_.onDuplicateAck(seq_.inFlight(), mss_, seq_.highestSent())) {
            // The third duplicate in a row: fast retransmit (RFC 5681 3.2).
            retransmitFirst();
        }

        final int window = clientWindow(segment);
        if (clientWindow_ == 0 && window > 0 && seq_.hasInFlight()) {
            // The window reopened with a probe out: resend from it now. A full client drops the probe,
            // and the hole past it waited for a timeout backed off by every probe: seconds.
            timer_.stopTiming();
            seq_.rewind();
            timer_.resetBackoff();
            retransmits_ = 0;
            timer_.cancel();
        }

        clientWindow_ = window;
        trySend();

        return true;
    }

    /* package */ void trySend() {
        if (!flow_.isEstablished()) {
            return;
        }

        if (seq_.isFinSent()) {
            return;
        }

        int inFlight = seq_.inFlight();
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
            pacer_.resumeWhenDue(stack_, mss_, this::trySend);
        }

        maybeSendFin(unsent);

        if (seq_.hasInFlight() && !timer_.isArmed()) {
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
        pacer_.cancel();
    }

    /* package */ void sendSynAck() {
        timer_.synAckSent();
        segments_.sendSynAck(seq_.iss());
    }

    /* package */ void sendAck() {
        segments_.send(seq_.nxt(), TcpSegment.ACK, new byte[0]);
    }

    /**
     * Resets the connection toward the client.
     */
    /* package */ void sendReset() {
        segments_.send(seq_.nxt(), TcpSegment.RST | TcpSegment.ACK, new byte[0]);
    }

    private void onNewAck(
            final int ack) {
        final int acked = seq_.acknowledge(ack);
        sendBuffer_.acknowledge(acked);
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
        if (seq_.hasInFlight()) {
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
        return ack == seq_.una() && segment.isBare() && seq_.hasInFlight() && clientWindow(segment) == clientWindow_;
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
        return clientWindow_ == 0 && unsent > 0 && !seq_.hasInFlight();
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
            segments_.send(seq_.nxt(), TcpSegment.FIN | TcpSegment.ACK, new byte[0]);
            seq_.finSent();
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
        final int seq = seq_.una() + offsetFromUna;
        final boolean retransmission = seq_.isRetransmission(seq);
        // Only new data is timed: the ACK of a retransmission can't say which copy arrived
        // (Karn's algorithm, RFC 6298 3).
        if (!retransmission) {
            timer_.time(seq);
        }

        // Straight from the send buffer into the packet: no intermediate copy.
        segments_.sendData(seq, length,
                (packet, offset) -> sendBuffer_.getBytes(offsetFromUna, packet, offset, length));
        seq_.sentTo(seq + length);

        return retransmission;
    }

    private void retransmitFirst() {
        timer_.stopTiming();
        final int buffered = sendBuffer_.readableBytes();
        if (buffered > 0) {
            final byte[] payload = new byte[Math.min(mss_, buffered)];
            sendBuffer_.getBytes(0, payload, 0, payload.length);
            segments_.send(seq_.una(), TcpSegment.ACK | TcpSegment.PSH, payload);
            segmentsSent_++;
            segmentsRetransmitted_++;

            meter_.segments(1, 1);
        } else if (seq_.isFinSent() && !seq_.isFinAcked()) {
            segments_.send(seq_.finSeq(), TcpSegment.FIN | TcpSegment.ACK, new byte[0]);
        }
    }

    private void onRetransmitTimeout() {
        if (flow_.isClosed() || !seq_.hasInFlight()) {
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
        // outstanding is resent after the data, at the same sequence number. A zero window's
        // probes aren't loss: the client is slow, not its link.
        if (clientWindow_ > 0) {
            congestion_.onTimeout(seq_.inFlight(), mss_);
        }

        timer_.stopTiming();
        seq_.rewind();
        trySend();
    }

    private void roundTrip(
            final long sentNanos) {
        final long micros = (stack_.nanoTime() - sentNanos) / NANOS_PER_MICRO;
        timer_.roundTrip(micros);
        meter_.roundTrip(micros);
    }

}
