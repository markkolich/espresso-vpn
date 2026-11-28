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

import io.netty.channel.epoll.Epoll;
import io.netty.channel.epoll.EpollDatagramChannel;
import io.netty.channel.epoll.EpollSocketChannel;
import io.netty.channel.socket.nio.NioDatagramChannel;
import io.netty.channel.socket.nio.NioSocketChannel;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

public final class NettyLoopTest {

    @Test
    public void usesNioWhenTheNativeTransportIsOff() {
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
    public void usesEpollOnlyWhereItIsAvailable() {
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

}
