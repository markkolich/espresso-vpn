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

package espresso.engine.loop;

import io.netty.bootstrap.Bootstrap;
import io.netty.channel.ChannelException;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.epoll.Epoll;
import io.netty.channel.epoll.EpollDatagramChannel;
import io.netty.channel.epoll.EpollSocketChannel;
import io.netty.channel.socket.nio.NioDatagramChannel;
import io.netty.channel.socket.nio.NioSocketChannel;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class NettyLoopTest {

    @Test
    public void usesNioWhenTheNativeTransportIsOffTest() {
        final NettyLoop loop = new NettyLoop("test-nio", false);
        try {
            assertEquals("nio", loop.getTransport());
            assertEquals(NioDatagramChannel.class, loop.getDatagramChannel());
            assertEquals(NioSocketChannel.class, loop.getSocketChannel());
        } finally {
            loop.shutdown();
        }
    }

    @Test
    public void usesEpollOnlyWhereItIsAvailableTest() {
        final NettyLoop loop = new NettyLoop("test-auto", true);
        try {
            if (Epoll.isAvailable()) {
                assertEquals("epoll", loop.getTransport());
                assertEquals(EpollDatagramChannel.class, loop.getDatagramChannel());
                assertEquals(EpollSocketChannel.class, loop.getSocketChannel());
            } else {
                assertEquals("nio", loop.getTransport());
                assertEquals(NioDatagramChannel.class, loop.getDatagramChannel());
            }
        } finally {
            loop.shutdown();
        }
    }

    /**
     * A socket that can't be created (out of file descriptors) fails its connect future on Netty's
     * global executor, whose thread runs a plain listener: a flow's callback, sealing ESP among
     * other things, raced the loop.
     */
    @Test
    public void runsListenersOnTheLoopEvenWhenTheSocketCannotBeCreatedTest() throws Exception {
        final NettyLoop loop = new NettyLoop("test-on-loop", false);
        try {
            final ChannelFuture future = new Bootstrap()
                    .group(loop.getGroup())
                    .channelFactory(() -> {
                        throw new ChannelException("Too many open files");
                    })
                    .handler(new ChannelInboundHandlerAdapter())
                    .connect(new InetSocketAddress("127.0.0.1", 9));
            final CompletableFuture<Boolean> plain = new CompletableFuture<>();
            final CompletableFuture<Boolean> onLoop = new CompletableFuture<>();
            loop.execute(() -> {
                future.addListener(f -> plain.complete(loop.inEventLoop()));
                loop.onLoop(future, f -> onLoop.complete(loop.inEventLoop() && !f.isSuccess()));
            });

            assertFalse(plain.get(5L, TimeUnit.SECONDS), "Netty runs a plain listener off the loop");
            assertTrue(onLoop.get(5L, TimeUnit.SECONDS));
        } finally {
            loop.shutdown();
        }
    }

}
