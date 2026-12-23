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

/**
 * Where a {@link TcpSender} is in its sequence space toward the client (RFC 9293 3.3.1): the
 * oldest unacknowledged byte, the next to send, the highest ever sent, and the FIN's place. A
 * retransmission timeout, or a zero window reopening with a probe out, rewinds the next to send
 * to the oldest unacknowledged byte; the highest sent stays where it was, since the client may
 * then acknowledge, at once, everything it already held past the hole. Arithmetic is modulo
 * 2^32 ({@link TcpSegment#seqGt}).
 *
 * <p>Confined to its flow's event loop.
 */
final class SendSequence {

    private final int iss_;
    private int una_;
    private int nxt_;
    // The highest sequence number sent so far: nxt_ goes back on a rewind.
    private int max_;

    // Whether a FIN is out, just before nxt_: cleared by a rewind, set again once acknowledged.
    private boolean finSent_;
    // Whether a FIN ever went: finSent_ is cleared when a timeout rewinds, finSeq_ is not.
    private boolean finEverSent_;
    private int finSeq_;
    private boolean finAcked_;

    /**
     * Starts at the initial send sequence number {@code iss}, its SYN-ACK sent.
     */
    /* package */ SendSequence(
            final int iss) {
        iss_ = iss;
        una_ = iss;
        nxt_ = iss + 1;
        max_ = nxt_;
    }

    /* package */ int iss() {
        return iss_;
    }

    /**
     * The oldest unacknowledged sequence number: the send buffer holds the bytes from here on.
     */
    /* package */ int una() {
        return una_;
    }

    /* package */ int nxt() {
        return nxt_;
    }

    /**
     * Bytes sent and not yet acknowledged, from {@link #una} to {@link #nxt}.
     */
    /* package */ int inFlight() {
        return nxt_ - una_;
    }

    /* package */ boolean hasInFlight() {
        return nxt_ != una_;
    }

    /* package */ boolean isFinSent() {
        return finSent_;
    }

    /* package */ boolean isFinAcked() {
        return finAcked_;
    }

    /* package */ int finSeq() {
        return finSeq_;
    }

    /**
     * The highest sequence number sent so far, data or FIN: {@link #nxt} moves back on a rewind,
     * this does not.
     */
    /* package */ int highestSent() {
        int highest = TcpSegment.seqGt(max_, nxt_) ? max_ : nxt_;
        if (finEverSent_ && TcpSegment.seqGt(finSeq_ + 1, highest)) {
            highest = finSeq_ + 1;
        }

        return highest;
    }

    /**
     * Whether data at {@code seq} was sent before: only a rewind sends it again.
     */
    /* package */ boolean isRetransmission(
            final int seq) {
        return TcpSegment.seqGt(max_, seq);
    }

    /**
     * The ACK that completes the handshake, acknowledging our SYN-ACK.
     */
    /* package */ void acknowledgeSyn(
            final int ack) {
        una_ = ack;
    }

    /**
     * Takes an ACK of new data, up to {@code ack}, and returns how many bytes of data it
     * acknowledges: the FIN, if it does, takes a sequence number but no byte.
     */
    /* package */ int acknowledge(
            final int ack) {
        int acked = ack - una_;
        if (finEverSent_ && ack == finSeq_ + 1) {
            finAcked_ = true;
            finSent_ = true;
            acked--;
        }

        una_ = ack;
        if (TcpSegment.seqGt(una_, nxt_)) {
            // The client already had it: carry on from there instead of resending it.
            nxt_ = una_;
        }

        return acked;
    }

    /**
     * Data up to {@code end} has gone.
     */
    /* package */ void sentTo(
            final int end) {
        if (TcpSegment.seqGt(end, nxt_)) {
            nxt_ = end;
        }

        if (TcpSegment.seqGt(end, max_)) {
            max_ = end;
        }
    }

    /**
     * A FIN has gone, at {@link #nxt}.
     */
    /* package */ void finSent() {
        finSeq_ = nxt_;
        finEverSent_ = true;
        nxt_++;
        finSent_ = true;
    }

    /**
     * Goes back to the oldest unacknowledged byte, to send again from there. A FIN that was out is
     * sent again after the data, at the same sequence number.
     */
    /* package */ void rewind() {
        nxt_ = una_;
        finSent_ = false;
    }

}
