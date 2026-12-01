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
import espresso.engine.loop.BatchedFlush;
import espresso.engine.loop.Scheduler.Cancellable;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelException;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelOption;
import io.netty.channel.socket.ChannelInputShutdownEvent;
import io.netty.channel.socket.SocketChannel;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetSocketAddress;
import java.util.Arrays;

/**
 * One TCP connection from a VPN client, terminated in userspace and relayed over an ordinary
 * socket from the server ("slirp" style): the client's handshake is answered only once the
 * upstream connect succeeds, bytes are relayed both ways, and each side's FIN is passed on.
 *
 * <p>Toward the client this is a small but real TCP sender: it keeps sent bytes until they are
 * acknowledged, retransmits on timeout (RFC 6298) and on three duplicate ACKs, recovering from
 * several losses in one window by resending each hole as a partial ACK reveals it (NewReno,
 * RFC 6582) rather than waiting out a timeout per segment, and limits what
 * is in flight to the client's window and a congestion window (RFC 5681). The window goes out
 * paced over the round trip ({@link Pacer}) rather than all at once, and shrinks back to the
 * initial window after an idle spell longer than the RTO (RFC 5681 4.1): bursty traffic such as a
 * remote desktop, quiet then a screen's worth at once, otherwise left in one burst of hundreds of
 * segments that a Wi-Fi access point or a router's queue drops. It accepts only
 * in-order data from the client, advertising as its window the room left in the upstream
 * socket's outbound buffer, so a slow server slows the client instead of filling memory.
 *
 * <p>What it measures goes to its client's {@link NetStack.Meter}: its round-trip samples, the
 * handshake's and those RFC 6298 times for the RTO, as the device's latency (the time from a
 * segment leaving Espresso to the device's ACK, over the tunnel and whatever link the device is
 * on); the upstream connect's time as the internet's; and how many data segments it sent, and
 * how many of them again, as the device's loss. It also keeps its own counts of all of these, and
 * the server name from the client's TLS ClientHello, for the device's live connections.
 *
 * <p>Confined to the event loop.
 */
final class TcpFlow implements BufferBudget.Waiter {

    private static final Logger LOG = LoggerFactory.getLogger(TcpFlow.class);

    /**
     * RFC 9293's default MSS, which every host must accept. It is also the floor for a client's
     * MSS option: a tiny MSS (Linux's CVE-2019-11479) would make the server send, and encrypt,
     * a packet for every few bytes of a download, starving every other client of the event loop.
     */
    private static final int DEFAULT_CLIENT_MSS = 536;
    private static final int MAX_WINDOW = 0xFFFF;

    /**
     * The Window Scale shift Espresso offers (RFC 7323) when the client offers one: windows up to
     * 64 KiB x 2^7 = 8 MiB, enough for a fast download over a long round trip. Without scaling a
     * flow is capped at 64 KiB per round trip: about 12 Mbit/s at 43 ms.
     */
    private static final int OUR_WINDOW_SCALE = 7;
    private static final int MAX_WINDOW_SCALE = 14;
    private static final int INITIAL_CWND_SEGMENTS = 10;
    private static final int DUP_ACK_THRESHOLD = 3;
    private static final int MAX_RETRANSMITS = 12;
    private static final long INITIAL_RTO_MILLIS = 1_000L;
    private static final long MIN_RTO_MILLIS = 200L;
    private static final long MAX_RTO_MILLIS = 60_000L;
    private static final long CLOSED_LINGER_MILLIS = 10_000L;
    private static final long NOT_ARMED = Long.MIN_VALUE;
    private static final long NANOS_PER_MICRO = 1_000L;
    private static final long NANOS_PER_MILLI = 1_000_000L;

    /**
     * The most server data held for the client, sent or not, before upstream reads pause.
     */
    private static final int MAX_SEND_BUFFER = 1024 * 1024;

    /**
     * What each write of client data to the upstream socket costs beyond its bytes, counted
     * against the buffer budget until the write completes: the segment's array header, Netty's
     * buffer, outbound-buffer entry, promise and listener. A generous estimate: Netty itself
     * counts 96 bytes per entry. Uncounted, a device sending one-byte segments to a server that
     * doesn't read held about 250 bytes of heap for every byte the budget saw.
     */
    /* package */ static final int WRITE_OVERHEAD = 256;

    /**
     * The largest congestion window: twice the send buffer, which bounds what can be in flight
     * anyway. Uncapped, slow start grew it by a segment per ACK for as long as nothing was lost, and
     * after a couple of GB it wrapped negative and the flow stopped sending for good.
     */
    /* package */ static final int MAX_CWND = 2 * MAX_SEND_BUFFER;

    private enum State {
        CONNECTING,
        SYN_RECEIVED,
        ESTABLISHED,
        CLOSED
    }

    private final NetStack stack_;
    private final FlowKey key_;
    private final BufferBudget.Device device_;
    private final InetSocketAddress upstream_;
    private final NetStack.Meter meter_;
    // Whether the upstream connect's time is a round trip to the internet.
    private final boolean timeConnect_;
    private final ByteBuf sendBuffer_ = Unpooled.buffer();

    private State state_ = State.CONNECTING;
    private Channel channel_;
    private BatchedFlush writer_;
    private boolean readPending_;
    private boolean upstreamEof_;

    // Client → us.
    private int rcvNxt_;
    private boolean clientFin_;

    // Us → client. The send buffer holds the bytes from sndUna onwards.
    private final int iss_;
    private int sndUna_;
    private int sndNxt_;
    // The highest sequence number sent so far: sndNxt goes back on a retransmission timeout.
    private int sndMax_;
    private int clientWindow_;

    // Window Scale shifts (RFC 7323); both 0 unless the client offered the option.
    private final int clientWindowScale_;
    private final int ourWindowScale_;
    private int mss_;
    private boolean finSent_;
    // Whether a FIN ever went: finSent_ is cleared when a timeout rewinds, finSeq_ is not.
    private boolean finEverSent_;
    private int finSeq_;
    private boolean finAcked_;

    // Congestion control and retransmission.
    private int cwnd_;
    private int ssthresh_ = Integer.MAX_VALUE;
    private int dupAcks_;
    // NewReno fast recovery (RFC 6582): while in it, a partial ACK resends the next hole at once
    // rather than waiting out a timeout per lost segment. recover_ is the highest sequence sent
    // when it began.
    private boolean inRecovery_;
    private int recover_;
    private long rto_ = INITIAL_RTO_MILLIS;
    private long srtt_ = -1L;
    private long rttvar_;
    // The smoothed round trip in microseconds, for pacing: srtt_ is whole milliseconds, and a
    // round trip over home Wi-Fi is a few.
    private long srttMicros_ = -1L;
    private final Pacer pacer_ = new Pacer();
    private Cancellable pacingTimer_;
    private long lastDataSentAt_ = NOT_ARMED;
    private boolean timing_;
    private int timedSeq_;
    private long timedAt_;
    private long timedAtNanos_;
    // The handshake's round trip counts only if the SYN-ACK went once (Karn's algorithm).
    private int synAcksSent_;
    private long synAckSentNanos_;
    private int retransmits_;
    // The retransmission timer is lazy: arming it on every ACK only moves the deadline, and the
    // one scheduled task re-arms itself if the deadline moved. Scheduling and cancelling a task
    // per ACK was a measurable cost on the event loop.
    private Cancellable retransmitTimer_;
    private long retransmitTimerAt_;
    private long retransmitDeadline_ = NOT_ARMED;

    private long lastActivity_;

    // For the live connections view.
    private final long openedAt_;
    private long bytesFromClient_;
    private long bytesToClient_;
    private long segmentsSent_;
    private long segmentsRetransmitted_;
    private long lowestRttMicros_ = -1L;
    private long connectMicros_ = -1L;
    // The connection's first bytes, until the TLS server name in them is known (or isn't there).
    private byte[] hello_;
    private int helloLength_;
    private boolean helloDone_;
    private String serverName_;

    /* package */ TcpFlow(
            final NetStack stack,
            final FlowKey key,
            final BufferBudget.Device device,
            final InetSocketAddress upstream,
            final TcpSegment syn,
            final NetStack.Meter meter,
            final boolean timeConnect) {
        stack_ = stack;
        key_ = key;
        device_ = device;
        upstream_ = upstream;
        meter_ = meter;
        timeConnect_ = timeConnect;
        rcvNxt_ = syn.sequence() + 1;
        // A SYN's window is never scaled.
        clientWindow_ = syn.window();
        clientWindowScale_ = syn.windowScale() >= 0 ? Math.min(syn.windowScale(), MAX_WINDOW_SCALE) : 0;
        ourWindowScale_ = syn.windowScale() >= 0 ? OUR_WINDOW_SCALE : 0;
        mss_ = Math.min(Math.max(syn.mss(), DEFAULT_CLIENT_MSS), stack.getMss());
        cwnd_ = INITIAL_CWND_SEGMENTS * mss_;
        iss_ = Bytes.randomInt();
        sndUna_ = iss_;
        sndNxt_ = iss_ + 1;
        sndMax_ = sndNxt_;
        lastActivity_ = stack.now();
        openedAt_ = lastActivity_;
    }

    /* package */ FlowKey getKey() {
        return key_;
    }

    /* package */ NetStack.Meter getMeter() {
        return meter_;
    }

    /**
     * The device whose limits this flow counts against.
     */
    /* package */ BufferBudget.Device getDevice() {
        return device_;
    }

    /* package */ long getLastActivity() {
        return lastActivity_;
    }

    /* package */ boolean isHalfClosed() {
        return clientFin_ || upstreamEof_;
    }

    /* package */ void connect() {
        final long started = stack_.nanoTime();
        final ChannelFuture future = stack_.tcpBootstrap(new UpstreamHandler(), this::readAllowance)
                .connect(upstream_);
        channel_ = future.channel();
        writer_ = new BatchedFlush(channel_);
        future.addListener(f -> {
            if (state_ == State.CLOSED) {
                channel_.close();
            } else if (f.isSuccess()) {
                connectMicros_ = micros(started);
                if (timeConnect_) {
                    meter_.internetRoundTrip(connectMicros_);
                }
                state_ = State.SYN_RECEIVED;
                sendSynAck();
                armRetransmitTimer();
            } else {
                LOG.debug("{}: connect to {} failed: {}", key_, upstream_, f.cause().getMessage());
                // Refuse the client's connection, as the server would have.
                sendSegment(0, rcvNxt_, TcpSegment.RST | TcpSegment.ACK, new byte[0]);
                close(false);
            }
        });
    }

    // Client segments

    /* package */ void onSegment(
            final TcpSegment segment) {
        lastActivity_ = stack_.now();
        if (segment.has(TcpSegment.RST)) {
            close(false);
            return;
        }
        if (segment.has(TcpSegment.SYN)) {
            // A retransmitted SYN: our SYN-ACK was lost.
            if (state_ == State.SYN_RECEIVED && segment.sequence() + 1 == rcvNxt_) {
                sendSynAck();
            }
            return;
        }
        if (state_ == State.CLOSED && segment.has(TcpSegment.FIN)) {
            // Our ACK of the client's FIN was lost.
            sendAck();
            return;
        }
        if (state_ == State.CONNECTING || state_ == State.CLOSED) {
            return;
        }
        if (segment.has(TcpSegment.ACK)) {
            onAck(segment);
            if (state_ == State.CLOSED) {
                return;
            }
        }
        if (state_ == State.ESTABLISHED && (segment.payload().length > 0 || segment.has(TcpSegment.FIN))) {
            onData(segment);
        }
        maybeFinish();
    }

    private void onAck(
            final TcpSegment segment) {
        final int ack = segment.acknowledgment();
        if (state_ == State.SYN_RECEIVED) {
            if (ack != iss_ + 1) {
                return;
            }
            state_ = State.ESTABLISHED;
            if (synAcksSent_ == 1) {
                roundTrip(synAckSentNanos_);
            }
            sndUna_ = ack;
            retransmits_ = 0;
            cancelRetransmitTimer();
            clientWindow_ = clientWindow(segment);
            requestRead();
            return;
        }
        if (seqGt(ack, highestSent())) {
            // Acknowledges data we never sent. Not sndNxt_: after a timeout rewinds it, the client
            // may acknowledge, at once, everything it had already received past the hole.
            sendAck();
            return;
        }

        if (seqGt(ack, sndUna_)) {
            int acked = ack - sndUna_;
            if (finEverSent_ && ack == finSeq_ + 1) {
                finAcked_ = true;
                finSent_ = true;
                acked--;
            }
            final int released = Math.min(acked, sendBuffer_.readableBytes());
            sendBuffer_.skipBytes(released);
            stack_.releaseBuffered(device_, released);
            sendBuffer_.discardSomeReadBytes();
            sndUna_ = ack;
            if (seqGt(sndUna_, sndNxt_)) {
                // The client already had it: carry on from there instead of resending it.
                sndNxt_ = sndUna_;
            }

            if (timing_ && seqGt(ack, timedSeq_)) {
                sampleRtt(stack_.now() - timedAt_);
                roundTrip(timedAtNanos_);
                timing_ = false;
            }
            if (inRecovery_ && seqGt(recover_, ack)) {
                // A partial ACK (RFC 6582 3.2 step 5): the next segment after it was lost too.
                // Resend it now, deflating the window by what was acknowledged.
                cwnd_ = Math.max(mss_, cwnd_ - acked + mss_);
                retransmitFirst();
            } else if (inRecovery_) {
                // A full ACK: recovery is over, carry on at the halved window (step 6).
                inRecovery_ = false;
                cwnd_ = ssthresh_;
            } else {
                final int increase = cwnd_ < ssthresh_ ? Math.min(acked, mss_) : Math.max(1, mss_ * mss_ / cwnd_);
                cwnd_ = grownWindow(cwnd_, increase);
            }
            dupAcks_ = 0;
            if (retransmits_ > 0) {
                // The path delivers again: drop the timeouts' exponential backoff, as Linux does,
                // rather than keep it until a fresh sample (only new data is timed, and after a
                // burst of losses most of what goes is resent). Kept, a timeout that had backed
                // off to most of a minute made the flow's next loss stall it for that long.
                rto_ = rtoFromEstimates();
            }
            retransmits_ = 0;
            cancelRetransmitTimer();
            if (sndNxt_ != sndUna_) {
                armRetransmitTimer();
            }
        } else if (ack == sndUna_ && segment.payload().length == 0 && !segment.has(TcpSegment.FIN)
                && sndNxt_ != sndUna_ && clientWindow(segment) == clientWindow_) {
            dupAcks_++;
            if (dupAcks_ == DUP_ACK_THRESHOLD && !inRecovery_) {
                // Fast retransmit (RFC 5681 3.2), and into fast recovery.
                ssthresh_ = Math.max((sndNxt_ - sndUna_) / 2, 2 * mss_);
                cwnd_ = grownWindow(ssthresh_, DUP_ACK_THRESHOLD * mss_);
                inRecovery_ = true;
                recover_ = highestSent();
                retransmitFirst();
            } else if (inRecovery_) {
                // Each further duplicate means a segment left the network (RFC 5681 3.2 step 4).
                cwnd_ = grownWindow(cwnd_, mss_);
            }
        }
        clientWindow_ = clientWindow(segment);
        trySend();
        requestRead();
    }

    private void onData(
            final TcpSegment segment) {
        if (clientFin_) {
            sendAck();
            return;
        }
        final byte[] payload = segment.payload();
        // Modulo 2^32, as a long: negating Integer.MIN_VALUE would overflow back to itself, and
        // made a segment 2^31 away look like a FIN for data never received.
        final long offset = segment.sequence() - rcvNxt_;
        if (offset > 0) {
            // Out of order; we only accept in-order data. The duplicate ACK prompts a resend.
            sendAck();
            return;
        }
        final long skip = -offset;
        final boolean fin = segment.has(TcpSegment.FIN);
        if (skip > payload.length || (skip == payload.length && !fin)) {
            // Entirely old data.
            sendAck();
            return;
        }

        final int fresh = (int) (payload.length - skip);
        final int accepted = Math.min(fresh, window());
        if (accepted > 0) {
            // Counted against the buffer budget, with what the write itself costs, until the
            // socket has written it.
            final long charged = accepted + WRITE_OVERHEAD;
            stack_.reserveBuffered(device_, charged);
            writer_.write(Unpooled.wrappedBuffer(payload, (int) skip, accepted))
                    .addListener(f -> stack_.releaseBuffered(device_, charged));
            rcvNxt_ += accepted;
            bytesFromClient_ += accepted;
            if (!helloDone_) {
                readServerName(payload, (int) skip, accepted);
            }
        }
        if (fin && accepted == fresh) {
            rcvNxt_++;
            clientFin_ = true;
            if (channel_ instanceof SocketChannel socket && socket.isActive()) {
                writer_.flushNow();
                socket.shutdownOutput();
            }
        }
        sendAck();
    }

    // Sending to the client

    private void trySend() {
        if (state_ != State.ESTABLISHED) {
            return;
        }
        if (finSent_) {
            return;
        }
        int inFlight = sndNxt_ - sndUna_;
        int unsent = sendBuffer_.readableBytes() - inFlight;
        if (inFlight == 0 && unsent > 0 && lastDataSentAt_ != NOT_ARMED) {
            cwnd_ = restartWindow(cwnd_, INITIAL_CWND_SEGMENTS * mss_, stack_.now() - lastDataSentAt_, rto_);
        }
        final int window = Math.min(clientWindow_, cwnd_);

        if (clientWindow_ == 0 && unsent > 0 && sndNxt_ == sndUna_) {
            // Zero window probe: one byte, retransmitted with backoff until the window opens. Not
            // counted as loss: the client is slow, not its link.
            sendData(1, inFlight);
            armRetransmitTimer();
            return;
        }
        int segments = 0;
        int retransmitted = 0;
        long credit = pacer_.available(stack_.nanoTime(), cwnd_, ssthresh_, srttMicros_, mss_);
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
        if (segments > 0) {
            segmentsSent_ += segments;
            segmentsRetransmitted_ += retransmitted;
            meter_.segments(segments, retransmitted);
            lastDataSentAt_ = stack_.now();
        }
        if (unsent > 0 && inFlight < window && credit <= 0L) {
            schedulePacing();
        }
        if (upstreamEof_ && unsent == 0) {
            finSeq_ = sndNxt_;
            finEverSent_ = true;
            sendSegment(sndNxt_, rcvNxt_, TcpSegment.FIN | TcpSegment.ACK, new byte[0]);
            sndNxt_++;
            finSent_ = true;
        }
        if (sndNxt_ != sndUna_ && retransmitDeadline_ == NOT_ARMED) {
            armRetransmitTimer();
        }
    }

    /**
     * The client's receive window in bytes: the segment's window field, scaled.
     */
    private int clientWindow(
            final TcpSegment segment) {
        return segment.window() << clientWindowScale_;
    }

    /**
     * Sends {@code length} bytes from the send buffer.
     *
     * @return true if this resends data sent before, after a retransmission timeout
     */
    private boolean sendData(
            final int length,
            final int offsetFromUna) {
        final int seq = sndUna_ + offsetFromUna;
        final boolean retransmission = seqGt(sndMax_, seq);
        // Only new data is timed: the ACK of a retransmission can't say which copy arrived
        // (Karn's algorithm, RFC 6298 3).
        if (!timing_ && !retransmission) {
            timing_ = true;
            timedSeq_ = seq;
            timedAt_ = stack_.now();
            timedAtNanos_ = stack_.nanoTime();
        }
        // Straight from the send buffer into the packet: no intermediate copy.
        final int index = sendBuffer_.readerIndex() + offsetFromUna;
        stack_.toClient(key_.clientIp(), TcpSegment.build(key_.remoteIp(), key_.remotePort(), key_.clientIp(),
                key_.clientPort(), seq, rcvNxt_, TcpSegment.ACK | TcpSegment.PSH, windowField(), -1, -1, length,
                (packet, offset) -> sendBuffer_.getBytes(index, packet, offset, length), stack_.nextIpId()));
        if (seqGt(seq + length, sndNxt_)) {
            sndNxt_ = seq + length;
        }
        if (seqGt(seq + length, sndMax_)) {
            sndMax_ = seq + length;
        }
        return retransmission;
    }

    private void retransmitFirst() {
        timing_ = false;
        final int buffered = sendBuffer_.readableBytes();
        if (buffered > 0) {
            final byte[] payload = new byte[Math.min(mss_, buffered)];
            sendBuffer_.getBytes(sendBuffer_.readerIndex(), payload);
            sendSegment(sndUna_, rcvNxt_, TcpSegment.ACK | TcpSegment.PSH, payload);
            segmentsSent_++;
            segmentsRetransmitted_++;
            meter_.segments(1, 1);
        } else if (finSent_ && !finAcked_) {
            sendSegment(finSeq_, rcvNxt_, TcpSegment.FIN | TcpSegment.ACK, new byte[0]);
        }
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
        onRetransmitTimeout();
    }

    private void onRetransmitTimeout() {
        if (state_ == State.CLOSED || sndNxt_ == sndUna_) {
            return;
        }
        if (++retransmits_ > MAX_RETRANSMITS) {
            LOG.debug("{}: client stopped acknowledging; aborting", key_);
            sendSegment(sndNxt_, rcvNxt_, TcpSegment.RST | TcpSegment.ACK, new byte[0]);
            close(true);
            return;
        }
        rto_ = Math.min(rto_ * 2, MAX_RTO_MILLIS);
        if (state_ == State.SYN_RECEIVED) {
            sendSynAck();
            armRetransmitTimer();
            return;
        }
        // Go back to the oldest unacknowledged byte and resend one segment from there; the
        // window then reopens as ACKs arrive (RFC 6298 5.4, RFC 5681 3.1). A FIN that was
        // outstanding is resent after the data, at the same sequence number.
        ssthresh_ = Math.max((sndNxt_ - sndUna_) / 2, 2 * mss_);
        cwnd_ = mss_;
        dupAcks_ = 0;
        inRecovery_ = false;
        timing_ = false;
        sndNxt_ = sndUna_;
        finSent_ = false;
        trySend();
    }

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
        final long micros = micros(sentNanos);
        srttMicros_ = srttMicros_ < 0L ? micros : (7 * srttMicros_ + micros) / 8;
        if (lowestRttMicros_ < 0L || micros < lowestRttMicros_) {
            lowestRttMicros_ = micros;
        }
        meter_.roundTrip(micros);
    }

    /**
     * Collects the connection's first bytes until {@link Sni} can tell the TLS server name, or
     * that there is none; then lets them go.
     */
    private void readServerName(
            final byte[] payload,
            final int offset,
            final int length) {
        if (hello_ == null) {
            hello_ = new byte[Math.min(Sni.MAX_CLIENT_HELLO, Math.max(length, 2 * stack_.getMss()))];
        }
        final int copied = Math.min(length, Sni.MAX_CLIENT_HELLO - helloLength_);
        if (helloLength_ + copied > hello_.length) {
            hello_ = Arrays.copyOf(hello_, Math.min(Sni.MAX_CLIENT_HELLO,
                    Math.max(hello_.length * 2, helloLength_ + copied)));
        }
        System.arraycopy(payload, offset, hello_, helloLength_, copied);
        helloLength_ += copied;
        final Sni.Result result = Sni.parse(hello_, helloLength_);
        if (result.status() == Sni.Status.MORE && helloLength_ < Sni.MAX_CLIENT_HELLO) {
            return;
        }
        serverName_ = result.name();
        helloDone_ = true;
        hello_ = null;
    }

    /**
     * What this flow is doing, for the live connections view.
     *
     * @param now the event loop's time
     * @param resolvedName the name the client looked up for this flow's address, or null
     */
    /* package */ NetStack.Connection connection(
            final long now,
            final String resolvedName) {
        final String state = switch (state_) {
            case CONNECTING, SYN_RECEIVED -> "connecting";
            case ESTABLISHED -> isHalfClosed() ? "closing" : "open";
            case CLOSED -> "closed";
        };
        final String host = serverName_ != null ? serverName_ : resolvedName;
        final String source = serverName_ != null ? NetStack.Connection.FROM_TLS
                : resolvedName != null ? NetStack.Connection.FROM_DNS : "";
        return new NetStack.Connection("TCP", state, key_.clientPort(), key_.remoteIp(), key_.remotePort(),
                host != null ? host : "", source, bytesFromClient_, bytesToClient_, lowestRttMicros_, connectMicros_,
                segmentsSent_, segmentsRetransmitted_, now - openedAt_, now - lastActivity_);
    }

    /**
     * The time since {@code startedNanos}, in microseconds.
     */
    private long micros(
            final long startedNanos) {
        return (stack_.nanoTime() - startedNanos) / NANOS_PER_MICRO;
    }

    private void armRetransmitTimer() {
        retransmitDeadline_ = stack_.now() + rto_;
        if (retransmitTimer_ == null) {
            scheduleRetransmitCheck(rto_);
        } else if (retransmitDeadline_ < retransmitTimerAt_) {
            // The RTO shrank: the pending check would fire too late.
            retransmitTimer_.cancel();
            scheduleRetransmitCheck(rto_);
        }
    }

    private void scheduleRetransmitCheck(
            final long delayMillis) {
        retransmitTimerAt_ = stack_.now() + delayMillis;
        retransmitTimer_ = stack_.schedule(delayMillis, this::onRetransmitTimer);
    }

    /**
     * Disarms the timer; the pending check, if any, then finds nothing to do.
     */
    private void cancelRetransmitTimer() {
        retransmitDeadline_ = NOT_ARMED;
    }

    private void stopRetransmitTimer() {
        cancelRetransmitTimer();
        if (retransmitTimer_ != null) {
            retransmitTimer_.cancel();
            retransmitTimer_ = null;
        }
    }

    private void sendSynAck() {
        if (synAcksSent_++ == 0) {
            synAckSentNanos_ = stack_.nanoTime();
        }
        // The SYN-ACK's own window is unscaled; it offers our shift if the client offered one.
        final int window = (int) Math.min(MAX_WINDOW, receiveRoom());
        stack_.toClient(key_.clientIp(), TcpSegment.build(key_.remoteIp(), key_.remotePort(), key_.clientIp(),
                key_.clientPort(), iss_, rcvNxt_, TcpSegment.SYN | TcpSegment.ACK, window, stack_.getMss(),
                ourWindowScale_ > 0 ? ourWindowScale_ : -1, 0, null, stack_.nextIpId()));
    }

    private void sendAck() {
        sendSegment(sndNxt_, rcvNxt_, TcpSegment.ACK, new byte[0]);
    }

    private void sendSegment(
            final int seq,
            final int ack,
            final int flags,
            final byte[] payload) {
        sendSegment(seq, ack, flags, payload, -1);
    }

    private void sendSegment(
            final int seq,
            final int ack,
            final int flags,
            final byte[] payload,
            final int mss) {
        stack_.toClient(key_.clientIp(), TcpSegment.build(key_.remoteIp(), key_.remotePort(), key_.clientIp(),
                key_.clientPort(), seq, ack, flags, windowField(), mss, payload, stack_.nextIpId()));
    }

    /**
     * Our receive window in bytes: the smaller of what the upstream socket can still queue
     * before it is unwritable, and what is left of the buffer budget for this device.
     */
    private long receiveRoom() {
        if (channel_ == null || !channel_.isActive() || clientFin_) {
            return clientFin_ ? 0L : MAX_WINDOW;
        }
        return Math.max(0L, Math.min(channel_.bytesBeforeUnwritable(), stack_.remainingBufferBudget(device_)));
    }

    /**
     * The window field for a (non-SYN) segment: {@link #receiveRoom()} in units of our scale.
     */
    private int windowField() {
        return (int) Math.min(MAX_WINDOW, receiveRoom() >> ourWindowScale_);
    }

    /**
     * Our receive window in bytes, as {@link #onData} enforces it.
     */
    private int window() {
        return (int) Math.min(Integer.MAX_VALUE, Math.min((long) MAX_WINDOW << ourWindowScale_, receiveRoom()));
    }

    private void requestRead() {
        if (state_ != State.ESTABLISHED || upstreamEof_ || readPending_ || !channel_.isActive()
                || sendBuffer_.readableBytes() >= MAX_SEND_BUFFER) {
            return;
        }
        if (stack_.remainingBufferBudget(device_) <= 0L) {
            // This device, or every device together, holds as much as the stack allows: wait to
            // be woken.
            stack_.waitForBufferBudget(this);
            return;
        }
        readPending_ = true;
        channel_.read();
    }

    /**
     * How much more the upstream socket may read now: what is left of the buffer budget for this
     * device, and of this flow's send buffer. Each read is sized to it ({@link
     * BudgetedRecvAllocator}), so a flow can't take in more than either allows.
     */
    /* package */ long readAllowance() {
        if (state_ == State.CLOSED) {
            return 0L;
        }
        return Math.min(stack_.remainingBufferBudget(device_), MAX_SEND_BUFFER - sendBuffer_.readableBytes());
    }

    /**
     * Called by the stack once buffer budget is free again: resume reading, and tell the client
     * the window may have reopened.
     */
    @Override
    public void onBudgetAvailable() {
        if (state_ == State.ESTABLISHED) {
            sendAck();
            requestRead();
        }
    }

    // Teardown

    private void maybeFinish() {
        if (clientFin_ && finAcked_) {
            // Both directions are closed. Linger briefly to re-ACK a retransmitted FIN.
            state_ = State.CLOSED;
            stopRetransmitTimer();
            cancelPacing();
            stack_.schedule(CLOSED_LINGER_MILLIS, () -> close(false));
        }
    }

    /**
     * Closes the flow and the upstream socket.
     *
     * @param resetUpstream true to abort the upstream connection rather than close it cleanly
     */
    /* package */ void close(
            final boolean resetUpstream) {
        state_ = State.CLOSED;
        stopRetransmitTimer();
        cancelPacing();
        if (channel_ != null && channel_.isOpen()) {
            if (resetUpstream) {
                // SO_LINGER 0 makes close() send RST instead of FIN. Best effort: some systems
                // refuse it on a socket that is already half closed.
                try {
                    channel_.config().setOption(ChannelOption.SO_LINGER, 0);
                } catch (final ChannelException e) {
                    LOG.debug("{}: could not set SO_LINGER: {}", key_, e.getMessage());
                }
            } else {
                writer_.flushNow();
            }
            channel_.close();
        }
        if (sendBuffer_.refCnt() > 0) {
            stack_.releaseBuffered(device_, sendBuffer_.readableBytes());
            sendBuffer_.release();
        }
        stack_.removeTcp(this);
    }

    /**
     * Aborts the flow toward the client too, e.g. when the client's IKE SA is gone.
     */
    /* package */ void abort() {
        if (state_ != State.CLOSED) {
            sendSegment(sndNxt_, rcvNxt_, TcpSegment.RST | TcpSegment.ACK, new byte[0]);
        }
        close(true);
    }

    private static boolean seqGt(
            final int a,
            final int b) {
        return a - b > 0;
    }

    /**
     * Receives from the upstream socket. Reads are pulled ({@code autoRead} is off) only while
     * the send buffer has room, which is what applies the client's backpressure to the server.
     */
    private final class UpstreamHandler extends ChannelInboundHandlerAdapter {

        @Override
        public void channelRead(
                final ChannelHandlerContext ctx,
                final Object msg) {
            final ByteBuf data = (ByteBuf) msg;
            try {
                if (state_ != State.CLOSED) {
                    bytesToClient_ += data.readableBytes();
                    stack_.reserveBuffered(device_, data.readableBytes());
                    sendBuffer_.writeBytes(data);
                    lastActivity_ = stack_.now();
                }
            } finally {
                data.release();
            }
        }

        @Override
        public void channelReadComplete(
                final ChannelHandlerContext ctx) {
            readPending_ = false;
            trySend();
            requestRead();
        }

        @Override
        public void channelWritabilityChanged(
                final ChannelHandlerContext ctx) {
            if (ctx.channel().isWritable() && state_ == State.ESTABLISHED) {
                // Our window reopened: tell the client.
                sendAck();
            }
        }

        @Override
        public void userEventTriggered(
                final ChannelHandlerContext ctx,
                final Object event) {
            if (event instanceof ChannelInputShutdownEvent) {
                // The server sent FIN. Keep the socket open for whatever the client still
                // sends, and pass the FIN on after the server's data.
                upstreamEof_ = true;
                readPending_ = false;
                trySend();
            }
        }

        @Override
        public void channelInactive(
                final ChannelHandlerContext ctx) {
            upstreamEof_ = true;
            readPending_ = false;
            if (state_ == State.ESTABLISHED) {
                trySend();
            }
        }

        @Override
        public void exceptionCaught(
                final ChannelHandlerContext ctx,
                final Throwable cause) {
            LOG.debug("{}: upstream error: {}", key_, cause.getMessage());
            abort();
        }

    }

}
