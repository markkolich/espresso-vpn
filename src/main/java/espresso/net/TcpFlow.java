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

package espresso.net;

import espresso.crypto.Bytes;
import espresso.loop.Scheduler.Cancellable;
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

/**
 * One TCP connection from a VPN client, terminated in userspace and relayed over an ordinary
 * socket from the server ("slirp" style): the client's handshake is answered only once the
 * upstream connect succeeds, bytes are relayed both ways, and each side's FIN is passed on.
 *
 * <p>Toward the client this is a small but real TCP sender: it keeps sent bytes until they are
 * acknowledged, retransmits on timeout (RFC 6298) and on three duplicate ACKs, and limits what
 * is in flight to the client's window and a congestion window (RFC 5681). It accepts only
 * in-order data from the client, advertising as its window the room left in the upstream
 * socket's outbound buffer, so a slow server slows the client instead of filling memory.
 *
 * <p>Confined to the event loop.
 */
final class TcpFlow {

    private static final Logger LOG = LoggerFactory.getLogger(TcpFlow.class);

    private static final int DEFAULT_CLIENT_MSS = 536;
    private static final int MAX_WINDOW = 0xFFFF;
    private static final int INITIAL_CWND_SEGMENTS = 10;
    private static final int DUP_ACK_THRESHOLD = 3;
    private static final int MAX_RETRANSMITS = 12;
    private static final long INITIAL_RTO_MILLIS = 1_000L;
    private static final long MIN_RTO_MILLIS = 200L;
    private static final long MAX_RTO_MILLIS = 60_000L;
    private static final long CLOSED_LINGER_MILLIS = 10_000L;

    /**
     * The most server data held for the client, sent or not, before upstream reads pause.
     */
    private static final int MAX_SEND_BUFFER = 256 * 1024;

    private enum State {
        CONNECTING,
        SYN_RECEIVED,
        ESTABLISHED,
        CLOSED
    }

    private final NetStack stack_;
    private final FlowKey key_;
    private final InetSocketAddress upstream_;
    private final ByteBuf sendBuffer_ = Unpooled.buffer();

    private State state_ = State.CONNECTING;
    private Channel channel_;
    private boolean readPending_;
    private boolean upstreamEof_;

    // Client → us.
    private int rcvNxt_;
    private boolean clientFin_;

    // Us → client. The send buffer holds the bytes from sndUna onwards.
    private final int iss_;
    private int sndUna_;
    private int sndNxt_;
    private int clientWindow_;
    private int mss_;
    private boolean finSent_;
    private int finSeq_;
    private boolean finAcked_;

    // Congestion control and retransmission.
    private int cwnd_;
    private int ssthresh_ = Integer.MAX_VALUE;
    private int dupAcks_;
    private long rto_ = INITIAL_RTO_MILLIS;
    private long srtt_ = -1L;
    private long rttvar_;
    private boolean timing_;
    private int timedSeq_;
    private long timedAt_;
    private int retransmits_;
    private Cancellable retransmitTimer_;

    private long lastActivity_;

    /* package */ TcpFlow(
            final NetStack stack,
            final FlowKey key,
            final InetSocketAddress upstream,
            final TcpSegment syn) {
        stack_ = stack;
        key_ = key;
        upstream_ = upstream;
        rcvNxt_ = syn.sequence() + 1;
        clientWindow_ = syn.window();
        mss_ = Math.min(syn.mss() > 0 ? syn.mss() : DEFAULT_CLIENT_MSS, stack.getMss());
        cwnd_ = INITIAL_CWND_SEGMENTS * mss_;
        iss_ = Bytes.randomInt();
        sndUna_ = iss_;
        sndNxt_ = iss_ + 1;
        lastActivity_ = stack.now();
    }

    /* package */ FlowKey getKey() {
        return key_;
    }

    /* package */ long getLastActivity() {
        return lastActivity_;
    }

    /* package */ boolean isHalfClosed() {
        return clientFin_ || upstreamEof_;
    }

    /* package */ void connect() {
        final ChannelFuture future = stack_.tcpBootstrap(new UpstreamHandler()).connect(upstream_);
        channel_ = future.channel();
        future.addListener(f -> {
            if (state_ == State.CLOSED) {
                channel_.close();
            } else if (f.isSuccess()) {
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
            sndUna_ = ack;
            retransmits_ = 0;
            cancelRetransmitTimer();
            clientWindow_ = segment.window();
            requestRead();
            return;
        }
        if (seqGt(ack, sndNxt_)) {
            // Acknowledges data we never sent.
            sendAck();
            return;
        }

        if (seqGt(ack, sndUna_)) {
            int acked = ack - sndUna_;
            if (finSent_ && ack == finSeq_ + 1) {
                finAcked_ = true;
                acked--;
            }
            final int released = Math.min(acked, sendBuffer_.readableBytes());
            sendBuffer_.skipBytes(released);
            stack_.releaseBuffered(released);
            sendBuffer_.discardSomeReadBytes();
            sndUna_ = ack;

            if (timing_ && seqGt(ack, timedSeq_)) {
                sampleRtt(stack_.now() - timedAt_);
                timing_ = false;
            }
            cwnd_ += cwnd_ < ssthresh_ ? Math.min(acked, mss_) : Math.max(1, mss_ * mss_ / cwnd_);
            dupAcks_ = 0;
            retransmits_ = 0;
            cancelRetransmitTimer();
            if (sndNxt_ != sndUna_) {
                armRetransmitTimer();
            }
        } else if (ack == sndUna_ && segment.payload().length == 0 && !segment.has(TcpSegment.FIN)
                && sndNxt_ != sndUna_ && segment.window() == clientWindow_) {
            dupAcks_++;
            if (dupAcks_ == DUP_ACK_THRESHOLD) {
                // Fast retransmit (RFC 5681 3.2).
                ssthresh_ = Math.max((sndNxt_ - sndUna_) / 2, 2 * mss_);
                cwnd_ = ssthresh_ + DUP_ACK_THRESHOLD * mss_;
                retransmitFirst();
            }
        }
        clientWindow_ = segment.window();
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
        final int offset = segment.sequence() - rcvNxt_;
        if (offset > 0) {
            // Out of order; we only accept in-order data. The duplicate ACK prompts a resend.
            sendAck();
            return;
        }
        final int skip = -offset;
        final boolean fin = segment.has(TcpSegment.FIN);
        if (skip > payload.length || (skip == payload.length && !fin)) {
            // Entirely old data.
            sendAck();
            return;
        }

        final int fresh = payload.length - skip;
        final int accepted = Math.min(fresh, window());
        if (accepted > 0) {
            // Counted against the stack's buffer budget until the socket has written it.
            stack_.reserveBuffered(accepted);
            channel_.writeAndFlush(Unpooled.wrappedBuffer(payload, skip, accepted))
                    .addListener(f -> stack_.releaseBuffered(accepted));
            rcvNxt_ += accepted;
        }
        if (fin && accepted == fresh) {
            rcvNxt_++;
            clientFin_ = true;
            if (channel_ instanceof SocketChannel socket && socket.isActive()) {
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
        final int window = Math.min(clientWindow_, cwnd_);

        if (clientWindow_ == 0 && unsent > 0 && sndNxt_ == sndUna_) {
            // Zero window probe: one byte, retransmitted with backoff until the window opens.
            sendData(1, inFlight);
            armRetransmitTimer();
            return;
        }
        while (unsent > 0 && inFlight < window) {
            final int length = Math.min(Math.min(mss_, unsent), window - inFlight);
            sendData(length, inFlight);
            inFlight += length;
            unsent -= length;
        }
        if (upstreamEof_ && unsent == 0) {
            finSeq_ = sndNxt_;
            sendSegment(sndNxt_, rcvNxt_, TcpSegment.FIN | TcpSegment.ACK, new byte[0]);
            sndNxt_++;
            finSent_ = true;
        }
        if (sndNxt_ != sndUna_ && retransmitTimer_ == null) {
            armRetransmitTimer();
        }
    }

    private void sendData(
            final int length,
            final int offsetFromUna) {
        final byte[] payload = new byte[length];
        sendBuffer_.getBytes(sendBuffer_.readerIndex() + offsetFromUna, payload);
        final int seq = sndUna_ + offsetFromUna;
        if (!timing_) {
            timing_ = true;
            timedSeq_ = seq;
            timedAt_ = stack_.now();
        }
        sendSegment(seq, rcvNxt_, TcpSegment.ACK | TcpSegment.PSH, payload);
        if (seqGt(seq + length, sndNxt_)) {
            sndNxt_ = seq + length;
        }
    }

    private void retransmitFirst() {
        timing_ = false;
        final int buffered = sendBuffer_.readableBytes();
        if (buffered > 0) {
            final byte[] payload = new byte[Math.min(mss_, buffered)];
            sendBuffer_.getBytes(sendBuffer_.readerIndex(), payload);
            sendSegment(sndUna_, rcvNxt_, TcpSegment.ACK | TcpSegment.PSH, payload);
        } else if (finSent_ && !finAcked_) {
            sendSegment(finSeq_, rcvNxt_, TcpSegment.FIN | TcpSegment.ACK, new byte[0]);
        }
    }

    private void onRetransmitTimeout() {
        retransmitTimer_ = null;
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
        rto_ = Math.min(MAX_RTO_MILLIS, Math.max(MIN_RTO_MILLIS, srtt_ + Math.max(1L, 4 * rttvar_)));
    }

    private void armRetransmitTimer() {
        cancelRetransmitTimer();
        retransmitTimer_ = stack_.schedule(rto_, this::onRetransmitTimeout);
    }

    private void cancelRetransmitTimer() {
        if (retransmitTimer_ != null) {
            retransmitTimer_.cancel();
            retransmitTimer_ = null;
        }
    }

    private void sendSynAck() {
        sendSegment(iss_, rcvNxt_, TcpSegment.SYN | TcpSegment.ACK, new byte[0], stack_.getMss());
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
                key_.clientPort(), seq, ack, flags, window(), mss, payload, stack_.nextIpId()));
    }

    /**
     * Our receive window: what the upstream socket can still queue before it is unwritable.
     */
    private int window() {
        if (channel_ == null || !channel_.isActive() || clientFin_) {
            return clientFin_ ? 0 : MAX_WINDOW;
        }
        // The smaller of the socket's room and what is left of the stack-wide buffer budget.
        final long room = Math.min(channel_.bytesBeforeUnwritable(), stack_.remainingBufferBudget());
        return (int) Math.max(0L, Math.min(MAX_WINDOW, room));
    }

    private void requestRead() {
        if (state_ != State.ESTABLISHED || upstreamEof_ || readPending_ || !channel_.isActive()
                || sendBuffer_.readableBytes() >= MAX_SEND_BUFFER) {
            return;
        }
        if (stack_.remainingBufferBudget() <= 0L) {
            // Every flow together is holding as much as the stack allows: wait to be woken.
            stack_.waitForBufferBudget(this);
            return;
        }
        readPending_ = true;
        channel_.read();
    }

    /**
     * Called by the stack once buffer budget is free again: resume reading, and tell the client
     * the window may have reopened.
     */
    /* package */ void onBufferBudgetAvailable() {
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
            cancelRetransmitTimer();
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
        cancelRetransmitTimer();
        if (channel_ != null && channel_.isOpen()) {
            if (resetUpstream) {
                // SO_LINGER 0 makes close() send RST instead of FIN. Best effort: some systems
                // refuse it on a socket that is already half closed.
                try {
                    channel_.config().setOption(ChannelOption.SO_LINGER, 0);
                } catch (final ChannelException e) {
                    LOG.debug("{}: could not set SO_LINGER: {}", key_, e.getMessage());
                }
            }
            channel_.close();
        }
        if (sendBuffer_.refCnt() > 0) {
            stack_.releaseBuffered(sendBuffer_.readableBytes());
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
                    stack_.reserveBuffered(data.readableBytes());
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
