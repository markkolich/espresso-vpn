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

package espresso.engine.loop;

import io.netty.bootstrap.Bootstrap;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelOutboundHandlerAdapter;
import io.netty.channel.socket.DatagramPacket;
import org.junit.jupiter.api.Test;

import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * On a real event loop and a loopback UDP socket: Netty's EmbeddedChannel runs pending tasks on
 * every write, so it cannot show writes waiting for one flush.
 */
public final class BatchedFlushTest {

    private static final long TIMEOUT_MILLIS = 5_000L;

    @Test
    public void flushesABurstOnceAfterTheTaskTest() throws Exception {
        final NettyLoop loop = new NettyLoop("test-flush", true);
        try (DatagramSocket receiver = new DatagramSocket(0, InetAddress.getLoopbackAddress())) {
            receiver.setSoTimeout((int) TIMEOUT_MILLIS);
            final AtomicInteger flushes = new AtomicInteger();
            final Channel channel = new Bootstrap()
                    .group(loop.getGroup())
                    .channel(loop.getDatagramChannel())
                    .handler(new CountingFlushes(flushes))
                    .bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0))
                    .sync()
                    .channel();
            final BatchedFlush writer = new BatchedFlush(channel);
            final InetSocketAddress to = (InetSocketAddress) receiver.getLocalSocketAddress();

            // Three writes in one loop task: none flushed until the task is done.
            final int duringTask = loop.call(() -> {
                for (final String text : new String[] {"one", "two", "three"}) {
                    writer.write(new DatagramPacket(Unpooled.copiedBuffer(text, StandardCharsets.UTF_8), to));
                }

                return flushes.get();
            }, TIMEOUT_MILLIS);
            assertEquals(0, duringTask);
            assertEquals(1, (int) loop.call(flushes::get, TIMEOUT_MILLIS));
            assertEquals("one", receive(receiver));
            assertEquals("two", receive(receiver));
            assertEquals("three", receive(receiver));

            // flushNow sends at once, within the task.
            final int afterFlushNow = loop.call(() -> {
                writer.write(new DatagramPacket(Unpooled.copiedBuffer("last", StandardCharsets.UTF_8), to));
                writer.flushNow();
                return flushes.get();
            }, TIMEOUT_MILLIS);
            assertEquals(2, afterFlushNow);
            assertEquals("last", receive(receiver));
            channel.close().sync();
        } finally {
            loop.shutdown();
        }
    }

    private static String receive(
            final DatagramSocket socket) throws Exception {
        final java.net.DatagramPacket packet = new java.net.DatagramPacket(new byte[64], 64);
        socket.receive(packet);

        return new String(packet.getData(), 0, packet.getLength(), StandardCharsets.UTF_8);
    }

    /**
     * Counts flushes that reach the channel.
     */
    private static final class CountingFlushes extends ChannelOutboundHandlerAdapter {

        private final AtomicInteger flushes_;

        private CountingFlushes(
                final AtomicInteger flushes) {
            flushes_ = flushes;
        }

        @Override
        public void flush(
                final ChannelHandlerContext ctx) {
            flushes_.incrementAndGet();
            ctx.flush();
        }

    }

}
