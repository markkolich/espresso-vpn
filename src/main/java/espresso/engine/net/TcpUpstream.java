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

import espresso.engine.loop.BatchedFlush;
import io.netty.buffer.ByteBuf;
import io.netty.channel.Channel;
import io.netty.channel.ChannelException;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelOption;
import io.netty.channel.epoll.EpollChannelOption;
import io.netty.channel.socket.ChannelInputShutdownEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetSocketAddress;

/**
 * The server side of a {@link TcpFlow}: its socket to the server, from the connect to the close.
 * Reads are pulled ({@code autoRead} is off) only while the flow's send buffer has room, which is
 * what applies the client's backpressure to the server. What the socket brings goes to the flow:
 * the connect's outcome, the server's data and FIN, and errors.
 *
 * <p>Confined to the event loop.
 */
final class TcpUpstream {

    private static final Logger LOG = LoggerFactory.getLogger(TcpUpstream.class);

    private static final long NANOS_PER_MICRO = 1_000L;

    /**
     * How long the kernel may go without the server taking anything of what the client sent,
     * once a finished flow's socket is closed, before it drops the connection.
     */
    /* package */ static final int FINISHED_USER_TIMEOUT_MILLIS = 30_000;

    private final TcpFlow flow_;
    private final FlowManager stack_;
    private final FlowKey key_;
    private final InetSocketAddress address_;
    private final SendBuffer sendBuffer_;

    private Channel channel_;
    private BatchedFlush writer_;
    private boolean readPending_;
    private boolean eof_;
    private long connectMicros_;

    /* package */ TcpUpstream(
            final TcpFlow flow,
            final FlowManager stack,
            final FlowKey key,
            final InetSocketAddress address,
            final SendBuffer sendBuffer) {
        connectMicros_ = -1L;

        flow_ = flow;
        stack_ = stack;
        key_ = key;
        address_ = address;
        sendBuffer_ = sendBuffer;
    }

    /**
     * Whether the server has sent its FIN, or the socket is gone.
     */
    /* package */ boolean isEof() {
        return eof_;
    }

    /**
     * How long the connect took, in microseconds, or -1 until it succeeds.
     */
    /* package */ long getConnectMicros() {
        return connectMicros_;
    }

    /**
     * Connects to the server, and hands the socket to {@code receiver} for the client's data. The
     * flow hears how it went: {@link TcpFlow#onConnected} or {@link TcpFlow#onConnectFailed}.
     */
    /* package */ void connect(
            final TcpReceiver receiver) {
        final long started = stack_.nanoTime();
        final ChannelFuture future = stack_.tcpBootstrap(new Handler(), flow_::readAllowance)
                .connect(address_);
        channel_ = future.channel();
        writer_ = new BatchedFlush(channel_);
        receiver.attach(channel_, writer_);
        stack_.onLoop(future, f -> {
            if (flow_.isClosed()) {
                // Not a socket that was never created: closing Netty's stand-in for one throws.
                if (channel_.isOpen()) {
                    channel_.close();
                }
            } else if (f.isSuccess()) {
                connectMicros_ = (stack_.nanoTime() - started) / NANOS_PER_MICRO;
                flow_.onConnected(connectMicros_);
            } else {
                LOG.debug("{}: connect to {} failed: {}", key_, address_, f.cause().getMessage());
                flow_.onConnectFailed();
            }
        });
    }

    /**
     * Pulls another read from the socket if the flow wants one: established, the server not
     * done, no read pending, and room in the send buffer. With no buffer budget left, waits to be
     * woken ({@link TcpFlow#onBudgetAvailable}).
     */
    /* package */ void requestRead() {
        if (!wantsRead()) {
            return;
        }

        if (sendBuffer_.allowance() <= 0L) {
            // The send buffer is full, and this device, or every device together, holds as much as
            // the stack allows: wait to be woken.
            stack_.waitForBufferBudget(flow_);
            return;
        }

        readPending_ = true;
        channel_.read();
    }

    /**
     * Closes the socket, if open: with {@code reset}, aborts the connection (RST) rather than
     * closing it cleanly (FIN), which first flushes what the client sent.
     */
    /* package */ void close(
            final boolean reset) {
        if (channel_ == null || !channel_.isOpen()) {
            return;
        }

        if (reset) {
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

    /**
     * Before the clean close of a flow both sides have finished: under epoll, lets the kernel go
     * {@value #FINISHED_USER_TIMEOUT_MILLIS} ms without progress ({@code TCP_USER_TIMEOUT}) before
     * it drops the closed socket. What the client sent may still be on its way to a server reading
     * slowly, which a reset would throw away; but a server that had sent its FIN and never read the
     * rest of an upload left the socket an orphan for about a minute, outside {@code max-tcp-flows},
     * holding it unsent. NIO has no such option: there it lingers as before.
     */
    /* package */ void expireIfStalled() {
        if (channel_ == null || !channel_.isOpen()) {
            return;
        }

        try {
            channel_.config().setOption(EpollChannelOption.TCP_USER_TIMEOUT, FINISHED_USER_TIMEOUT_MILLIS);
        } catch (final ChannelException e) {
            LOG.debug("{}: could not set TCP_USER_TIMEOUT: {}", key_, e.getMessage());
        }
    }

    private boolean wantsRead() {
        if (!flow_.isEstablished() || eof_ || readPending_) {
            return false;
        }

        return channel_.isActive() && sendBuffer_.readableBytes() < TcpFlow.MAX_SEND_BUFFER;
    }

    private void onEof() {
        eof_ = true;
        readPending_ = false;
        flow_.onUpstreamEof();
    }

    /**
     * The socket's events, passed to the flow.
     */
    private final class Handler extends ChannelInboundHandlerAdapter {

        @Override
        public void channelRead(
                final ChannelHandlerContext ctx,
                final Object msg) {
            final ByteBuf data = (ByteBuf) msg;
            try {
                flow_.onUpstreamData(data);
            } finally {
                data.release();
            }
        }

        @Override
        public void channelReadComplete(
                final ChannelHandlerContext ctx) {
            readPending_ = false;
            flow_.onUpstreamReadComplete();
        }

        @Override
        public void channelWritabilityChanged(
                final ChannelHandlerContext ctx) {
            if (ctx.channel().isWritable()) {
                flow_.onUpstreamWritable();
            }
        }

        @Override
        public void userEventTriggered(
                final ChannelHandlerContext ctx,
                final Object event) {
            if (event instanceof ChannelInputShutdownEvent) {
                // The server sent FIN. Keep the socket open for whatever the client still
                // sends, and pass the FIN on after the server's data.
                onEof();
            }
        }

        @Override
        public void channelInactive(
                final ChannelHandlerContext ctx) {
            onEof();
        }

        @Override
        public void exceptionCaught(
                final ChannelHandlerContext ctx,
                final Throwable cause) {
            LOG.debug("{}: upstream error: {}", key_, cause.getMessage());
            flow_.abort();
        }

    }

}
