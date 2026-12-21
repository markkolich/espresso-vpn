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

import io.netty.channel.Channel;
import io.netty.channel.ChannelFuture;

/**
 * Writes to a channel and flushes once after the event loop's current task, rather than once
 * per write: a burst (a read loop's worth of packets, or a batch back from a crypto thread)
 * leaves in as few system calls as the transport can manage. With epoll that is one
 * {@code sendmmsg} for many datagrams, or one {@code writev} for many TCP buffers; with NIO,
 * still one call per datagram. Writes from another thread flush at once, as before.
 *
 * <p>The state is confined to the channel's event loop.
 */
public final class BatchedFlush {

    private final Channel channel_;
    private boolean flushScheduled_;

    public BatchedFlush(
            final Channel channel) {
        channel_ = channel;
    }

    public ChannelFuture write(
            final Object message) {
        if (!channel_.eventLoop().inEventLoop()) {
            return channel_.writeAndFlush(message);
        }

        final ChannelFuture future = channel_.write(message);
        if (!flushScheduled_) {
            flushScheduled_ = true;
            channel_.eventLoop().execute(this::flush);
        }

        return future;
    }

    /**
     * Flushes what is written so far now: before shutting down output or closing, which in
     * Netty fail writes that were never flushed.
     */
    public void flushNow() {
        channel_.flush();
    }

    private void flush() {
        flushScheduled_ = false;
        channel_.flush();
    }

}
