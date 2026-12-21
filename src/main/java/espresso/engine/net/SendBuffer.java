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

/**
 * A TCP flow's data from the server, held until the client acknowledges it, and charged against
 * the buffer budget for the heap it takes: its capacity, not only the bytes still unacknowledged.
 * Charged for those alone, a buffer that once held a megabyte kept its array after the client had
 * acknowledged every byte, which the budget saw as nothing: a device's idle flows could hold
 * gigabytes.
 *
 * <p>A ring: data wraps around the end of the array, so nothing is ever moved to make room. A
 * buffer compacted when it reached the end of its array moved all it held, up to a megabyte, for
 * each read: held full by a slow client, with each ACK freeing a segment or two, that was a
 * megabyte copied per few KB sent, on the loop that carries every device's traffic. Only resizing
 * copies ({@link #bytesCopied()}).
 *
 * <p>It grows to {@link #FLOOR} and then only by doubling, and only when the budget can afford
 * the whole growth ({@link #allowance()} sizes each read to fit): grown by what the budget had
 * left instead, a large buffer near the limit copied itself whole to gain a few KB, again and
 * again. Once at most a quarter full it shrinks to twice what it holds, but not below the floor,
 * so a download that fills and drains it doesn't reallocate on every ACK; {@link #trim()}, from
 * the stack's periodic reaper, takes it below the floor, and frees it once empty.
 *
 * <p>Confined to the event loop.
 */
final class SendBuffer {

    /**
     * The first size, and the smallest an ACK shrinks it to.
     */
    /* package */ static final int FLOOR = 64 * 1024;

    private static final byte[] EMPTY = new byte[0];

    private final BufferBudget budget_;
    private final BufferBudget.Device device_;
    private final int maxBytes_;

    private byte[] array_;
    // Where the first unacknowledged byte is, and how many there are from there, wrapping around.
    private int head_;
    private int size_;
    private boolean released_;
    private long bytesCopied_;

    /**
     * Creates an empty buffer.
     *
     * <p>{@code maxBytes}: the most unacknowledged data it holds.
     */
    /* package */ SendBuffer(
            final BufferBudget budget,
            final BufferBudget.Device device,
            final int maxBytes) {
        array_ = EMPTY;

        budget_ = budget;
        device_ = device;
        maxBytes_ = maxBytes;
    }

    /**
     * The data not yet acknowledged.
     */
    /* package */ int readableBytes() {
        return size_;
    }

    /**
     * What the buffer is charged against the budget, which is its capacity.
     */
    /* package */ int capacity() {
        return array_.length;
    }

    /**
     * Every byte resizing has copied from one array to the next: the only copying the buffer does
     * besides taking data in and handing it out. For tests.
     */
    /* package */ long bytesCopied() {
        return bytesCopied_;
    }

    /**
     * How much more it may take in now: the room it has, or would have once grown, within its
     * limit.
     */
    /* package */ long allowance() {
        return Math.min(maxBytes_, grownCapacity()) - size_;
    }

    /**
     * Copies unacknowledged data out, from {@code offset} bytes past the first.
     */
    /* package */ void getBytes(
            final int offset,
            final byte[] destination,
            final int destinationOffset,
            final int length) {
        if (length == 0) {
            return;
        }

        final int start = (head_ + offset) % array_.length;
        final int first = Math.min(length, array_.length - start);
        System.arraycopy(array_, start, destination, destinationOffset, first);
        System.arraycopy(array_, 0, destination, destinationOffset + first, length - first);
    }

    /**
     * Takes in what was read from the server: no more than {@link #allowance()}, but for a pull that
     * lost a race for the budget (a byte past it, taken in exactly) and epoll draining a socket the
     * server closed (doubled for).
     */
    /* package */ void write(
            final ByteBuf data) {
        final int incoming = data.readableBytes();
        if (incoming == 0) {
            return;
        }

        if (size_ + incoming > array_.length) {
            final int grown = grownCapacity();
            final long limit = Math.min(maxBytes_, grown);
            if (size_ + incoming <= grown) {
                resize(grown);
            } else if (size_ <= limit && size_ + incoming <= limit + 1L) {
                // A byte past the allowance: a pull that lost a race for the budget (a read buffer
                // can't be empty, see BudgetedRecvAllocator). Grown by exactly that, so the device's
                // share is overshot by no more.
                resize(size_ + incoming);
            } else {
                // Further past it: epoll draining a socket the server closed, which it reads to the
                // end whatever the budget. Doubled, not grown by what came in: grown a byte at a time,
                // each byte copied the whole buffer, up to a megabyte, and kept the loop busy for
                // minutes under fast.com.
                resize((int) Math.max(size_ + incoming, 2L * array_.length));
            }
        }

        final int tail = (head_ + size_) % array_.length;
        final int first = Math.min(incoming, array_.length - tail);
        data.readBytes(array_, tail, first);
        data.readBytes(array_, 0, incoming - first);
        size_ += incoming;
    }

    /**
     * Drops data the client acknowledged, and shrinks the buffer once it is at most a quarter full,
     * not below {@link #FLOOR}.
     */
    /* package */ void acknowledge(
            final int bytes) {
        final int acknowledged = Math.min(bytes, size_);
        size_ -= acknowledged;
        head_ = size_ == 0 ? 0 : (head_ + acknowledged) % array_.length;
        if (4L * size_ <= array_.length && array_.length > FLOOR) {
            resize(Math.max(FLOOR, 2 * size_));
        }
    }

    /**
     * Shrinks the buffer once it is at most a quarter full, below the floor too, and frees it once
     * empty. For the stack's reaper: a flow that stops for a while keeps none of what it no longer
     * needs.
     */
    /* package */ void trim() {
        if (!released_ && 4L * size_ <= array_.length && array_.length > 0) {
            resize(2 * size_);
        }
    }

    /**
     * Frees the buffer and everything it was charged. Safe to call more than once.
     */
    /* package */ void release() {
        if (!released_) {
            released_ = true;
            budget_.release(device_, array_.length);
            array_ = EMPTY;
            head_ = 0;
            size_ = 0;
        }
    }

    /**
     * The capacity its next growth would take it to: twice what it is, and at least {@link #FLOOR},
     * if the budget can afford all of it. If not, a buffer under the floor grows as far as the budget
     * allows (copying it is cheap), and a larger one stays as it is, waiting for budget rather than
     * copying itself whole to grow a little.
     */
    private int grownCapacity() {
        final int capacity = array_.length;
        final long left = Math.max(0L, budget_.remaining(device_));
        final int target = (int) Math.min(Math.max(FLOOR, 2L * capacity), maxBytes_);
        if (target - capacity <= left) {
            return target;
        }

        return capacity < FLOOR ? (int) (capacity + left) : capacity;
    }

    /**
     * Moves what is unacknowledged to the start of a new array of {@code capacity} bytes, which must
     * fit it, and charges the difference.
     */
    private void resize(
            final int capacity) {
        final byte[] resized = capacity == 0 ? EMPTY : new byte[capacity];
        if (size_ > 0) {
            getBytes(0, resized, 0, size_);
            bytesCopied_ += size_;
        }

        final int previous = array_.length;
        array_ = resized;
        head_ = 0;
        if (capacity > previous) {
            budget_.reserve(device_, capacity - previous);
        } else if (capacity < previous) {
            budget_.release(device_, previous - capacity);
        }
    }

}
