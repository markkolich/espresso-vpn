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

import io.netty.buffer.ByteBuf;
import io.netty.buffer.ByteBufAllocator;
import io.netty.channel.AdaptiveRecvByteBufAllocator;
import io.netty.channel.ChannelConfig;
import io.netty.channel.MaxMessagesRecvByteBufAllocator;
import io.netty.util.UncheckedBooleanSupplier;

import java.util.function.LongSupplier;

/**
 * Sizes an upstream TCP socket's reads to what its flow may still buffer. Netty's usual
 * allocator guesses from past reads, up to 64 KiB, so a flow allowed a few bytes could still take
 * in 64 KiB, and every flow with a read pulled could do so at once: 1024 flows, 64 MiB past the
 * budget. Here each buffer is cut to the allowance before the socket fills it, and reading stops
 * once it is used up. The flow counts what it reads before the next buffer is sized, so a pull
 * overshoots by at most one byte: a buffer can't be empty. The exception is epoll after the
 * server's FIN, which reads to the end whatever the allowance (see {@link BudgetedHandle#guess()}):
 * what the kernel already holds, read in the usual sizes.
 */
final class BudgetedRecvAllocator implements MaxMessagesRecvByteBufAllocator {

    private final AdaptiveRecvByteBufAllocator delegate_;
    private final LongSupplier allowance_;

    /**
     * Creates an allocator.
     *
     * <p>{@code allowance}: how many more bytes the flow may take in now; zero or less for none.
     */
    /* package */ BudgetedRecvAllocator(
            final LongSupplier allowance) {
        delegate_ = new AdaptiveRecvByteBufAllocator();

        allowance_ = allowance;
    }

    @Override
    public ExtendedHandle newHandle() {
        return new BudgetedHandle((ExtendedHandle) delegate_.newHandle(), allowance_);
    }

    @Override
    public int maxMessagesPerRead() {
        return delegate_.maxMessagesPerRead();
    }

    @Override
    public MaxMessagesRecvByteBufAllocator maxMessagesPerRead(
            final int maxMessagesPerRead) {
        delegate_.maxMessagesPerRead(maxMessagesPerRead);
        return this;
    }

    /**
     * Netty's epoll transport needs an {@link ExtendedHandle}.
     */
    /* package */ static final class BudgetedHandle extends DelegatingHandle implements ExtendedHandle {

        private final LongSupplier allowance_;
        // Reads since this read loop began.
        private int reads_;

        /* package */ BudgetedHandle(
                final ExtendedHandle delegate,
                final LongSupplier allowance) {
            super(delegate);
            allowance_ = allowance;
        }

        @Override
        public ByteBuf allocate(
                final ByteBufAllocator alloc) {
            return alloc.ioBuffer(guess());
        }

        /**
         * The allowance, at least a byte. Except once a read loop goes on with nothing allowed: only
         * epoll does, after the server's FIN, reading the socket to the end in this one task whatever
         * we say ({@code EpollRecvByteAllocatorHandle.continueReading} skips ours). Then the usual
         * size: a byte at a time, a few megabytes in the kernel were millions of reads, with nothing
         * else run on the loop until they were done.
         */
        @Override
        public int guess() {
            final long allowance = allowance_.getAsLong();
            if (allowance <= 0L && reads_ > 0) {
                return delegate().guess();
            }

            final int guess = delegate().guess();
            return (int) Math.max(1L, Math.min(guess, allowance));
        }

        @Override
        public void reset(
                final ChannelConfig config) {
            reads_ = 0;
            super.reset(config);
        }

        @Override
        public void incMessagesRead(
                final int numMessages) {
            reads_ += numMessages;
            super.incMessagesRead(numMessages);
        }

        @Override
        public boolean continueReading() {
            return allowance_.getAsLong() > 0L && delegate().continueReading();
        }

        @Override
        public boolean continueReading(
                final UncheckedBooleanSupplier maybeMoreDataSupplier) {
            return allowance_.getAsLong() > 0L
                    && ((ExtendedHandle) delegate()).continueReading(maybeMoreDataSupplier);
        }

    }

}
