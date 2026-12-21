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

import espresso.engine.loop.NettyLoop;
import io.netty.bootstrap.Bootstrap;
import io.netty.buffer.ByteBuf;
import io.netty.channel.Channel;
import io.netty.channel.ChannelConfig;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelOption;
import io.netty.channel.RecvByteBufAllocator;
import io.netty.channel.embedded.EmbeddedChannel;
import org.junit.jupiter.api.Test;

import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Reads from a real socket with 64 KiB waiting, as an upstream TCP socket does (pulled, with
 * {@code autoRead} off): Netty's usual allocator would read up to 64 KiB a pull, whatever the
 * flow's budget.
 */
public final class BudgetedRecvAllocatorTest {

    private static final int SENT = 64 * 1024;
    private static final long TIMEOUT_SECONDS = 10L;

    private final AtomicLong allowance_;
    private final AtomicLong read_;
    private final Semaphore pulls_;

    public BudgetedRecvAllocatorTest() {
        allowance_ = new AtomicLong();
        read_ = new AtomicLong();
        pulls_ = new Semaphore(0);
    }

    @Test
    public void eachPullReadsNoMoreThanTheAllowanceTest() throws Exception {
        final NettyLoop loop = new NettyLoop("allocator-test", true);
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            final Channel channel = new Bootstrap()
                    .group(loop.getGroup())
                    .channel(loop.getSocketChannel())
                    .option(ChannelOption.AUTO_READ, false)
                    .option(ChannelOption.RECVBUF_ALLOCATOR, new BudgetedRecvAllocator(allowance_::get))
                    .handler(new Counter())
                    .connect(server.getLocalSocketAddress())
                    .sync()
                    .channel();
            try (Socket peer = server.accept()) {
                final OutputStream out = peer.getOutputStream();
                out.write(new byte[SENT]);
                out.flush();
                // Let it all arrive: a pull reads what is there.
                Thread.sleep(250L);

                allowance_.set(10_000L);
                while (allowance_.get() > 0L) {
                    pull(channel);
                    assertTrue(read_.get() <= 10_000L, "read " + read_.get() + " bytes, past the allowance");
                }

                assertEquals(10_000L, read_.get(), "exactly the allowance, though 64 KiB was waiting");

                // Nothing allowed: a buffer can't be empty, so a pull takes at most one byte.
                pull(channel);
                assertEquals(10_001L, read_.get());

                allowance_.set(Long.MAX_VALUE / 2);
                final long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(TIMEOUT_SECONDS);
                while (read_.get() < SENT && System.nanoTime() < deadline) {
                    pull(channel);
                }

                assertEquals(SENT, read_.get(), "with room again, the rest is read");
            } finally {
                channel.close().sync();
            }
        } finally {
            loop.shutdown();
        }
    }

    /**
     * Epoll, once the server's FIN has arrived, reads the socket to the end in one loop whatever the
     * allowance. Read a byte at a time, a few megabytes in the kernel were millions of reads with
     * nothing else run on the loop meanwhile: a loop that goes on with nothing allowed reads the
     * usual size. A pull with nothing allowed still reads a byte.
     */
    @Test
    public void readLoopGoingOnWithNothingAllowedReadsTheUsualSizeTest() {
        final ChannelConfig config = new EmbeddedChannel().config();
        final RecvByteBufAllocator.ExtendedHandle handle = new BudgetedRecvAllocator(allowance_::get).newHandle();
        handle.reset(config);
        allowance_.set(0L);
        assertEquals(1, handle.guess(), "a pull with nothing allowed");
        handle.lastBytesRead(1);
        handle.incMessagesRead(1);

        assertTrue(handle.guess() > 1, "read on regardless: epoll draining, " + handle.guess());
        handle.reset(config);
        assertEquals(1, handle.guess(), "a new pull: a byte again");
    }

    private void pull(
            final Channel channel) throws InterruptedException {
        channel.read();
        assertTrue(pulls_.tryAcquire(TIMEOUT_SECONDS, TimeUnit.SECONDS), "the pull completed");
    }

    /**
     * Counts what each read brings in against the allowance, as {@link TcpFlow} does before the
     * next buffer is sized.
     */
    private final class Counter extends ChannelInboundHandlerAdapter {

        @Override
        public void channelRead(
                final ChannelHandlerContext ctx,
                final Object msg) {
            final ByteBuf data = (ByteBuf) msg;
            try {
                read_.addAndGet(data.readableBytes());
                allowance_.addAndGet(-data.readableBytes());
            } finally {
                data.release();
            }
        }

        @Override
        public void channelReadComplete(
                final ChannelHandlerContext ctx) {
            pulls_.release();
        }

    }

}
