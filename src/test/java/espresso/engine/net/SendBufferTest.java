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
import io.netty.buffer.Unpooled;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class SendBufferTest {

    private static final int MAX = 1024 * 1024;
    private static final int READ = 64 * 1024;

    private final BufferBudget budget_;
    private final BufferBudget.Device device_;
    private final SendBuffer buffer_;

    public SendBufferTest() {
        budget_ = new BufferBudget(32L * MAX, 16L * MAX, 1024, 1024, 0.75);
        device_ = budget_.device("alice");
        buffer_ = new SendBuffer(budget_, device_, MAX);
    }

    /**
     * The bug: after a 1 MiB download the client had acknowledged, the flow still held a 1 MiB
     * array while the budget counted nothing. Now the budget counts the array, which drops to the
     * floor while the flow is in use, and goes once the reaper trims it.
     */
    @Test
    public void drainedBufferKeepsTheFloorUntilTrimmedTest() {
        fill(MAX);
        assertEquals(MAX, buffer_.readableBytes());
        assertEquals(buffer_.capacity(), device_.getBuffered(), "charged for its capacity");

        buffer_.acknowledge(MAX);
        assertEquals(SendBuffer.FLOOR, buffer_.capacity());
        assertEquals(SendBuffer.FLOOR, device_.getBuffered());

        buffer_.trim();
        assertEquals(0, buffer_.capacity());
        assertEquals(0L, device_.getBuffered());
        assertEquals(0L, budget_.getBuffered());
    }

    /**
     * A client acknowledging all but one byte used to keep the whole array charged at one byte.
     */
    @Test
    public void acknowledgingAllButOneByteFreesTheRestTest() {
        fill(MAX);
        buffer_.acknowledge(MAX - 1);
        assertEquals(1, buffer_.readableBytes());
        assertEquals(SendBuffer.FLOOR, buffer_.capacity());
        buffer_.trim();
        assertEquals(2, buffer_.capacity());
        assertEquals(2L, device_.getBuffered());
    }

    /**
     * A download that fills and drains its buffer keeps the floor between reads: no new array
     * after every ACK.
     */
    @Test
    public void busyFlowKeepsItsFloorTest() {
        for (int i = 0; i < 10; i++) {
            fill(READ);
            buffer_.acknowledge(READ);
            assertEquals(SendBuffer.FLOOR, buffer_.capacity());
        }

        // A trimmed one grows straight back to the floor, not a few bytes at a time.
        buffer_.trim();
        assertEquals(SendBuffer.FLOOR, buffer_.allowance());
    }

    /**
     * Partly acknowledged, it keeps its array: a flow that fills and drains doesn't reallocate on
     * every ACK.
     */
    @Test
    public void keepsItsCapacityUntilAtMostAQuarterFullTest() {
        fill(MAX);
        final int capacity = buffer_.capacity();
        buffer_.acknowledge(MAX / 2);
        assertEquals(capacity, buffer_.capacity());
        buffer_.acknowledge(MAX / 4);

        assertEquals(MAX / 2, buffer_.capacity(), "shrunk to twice what is left");
        assertEquals(buffer_.capacity(), device_.getBuffered());
    }

    /**
     * Reads sized to the allowance never take the device past its budget, and the buffer grows only
     * by doubling: never a copy of the whole array to gain what little budget is left.
     */
    @Test
    public void growsOnlyByDoublingWithinTheBudgetTest() {
        final BufferBudget small = new BufferBudget(MAX, 300_000L, 1024, 1024, 0.75);
        final BufferBudget.Device device = small.device("bob");
        final SendBuffer buffer = new SendBuffer(small, device, MAX);
        for (long allowance = buffer.allowance(); allowance > 0L; allowance = buffer.allowance()) {
            buffer.write(Unpooled.wrappedBuffer(new byte[(int) Math.min(allowance, 3_000L)]));
            assertTrue(device.getBuffered() <= 300_000L, "charged " + device.getBuffered());
            assertEquals(buffer.capacity(), device.getBuffered());
            assertTrue(Integer.bitCount(buffer.capacity() / SendBuffer.FLOOR) == 1
                    && buffer.capacity() % SendBuffer.FLOOR == 0, "capacity " + buffer.capacity());
        }

        // 64, 128, 256 KiB: doubling again to 512 KiB would pass the budget, so it waits instead.
        assertEquals(256 * 1024, buffer.capacity());
        assertEquals(256 * 1024, buffer.readableBytes());
    }

    /**
     * Under the floor, with less budget left than the floor, it takes what there is: copying a small
     * array is cheap, and the flow isn't stalled for want of a whole 64 KiB.
     */
    @Test
    public void startsSmallerWhenTheBudgetIsAlmostUsedUpTest() {
        final BufferBudget small = new BufferBudget(MAX, 100_000L, 1024, 1024, 0.75);
        final BufferBudget.Device device = small.device("carol");
        small.reserve(device, 90_000L);
        final SendBuffer buffer = new SendBuffer(small, device, MAX);
        assertEquals(10_000L, buffer.allowance());
        buffer.write(Unpooled.wrappedBuffer(new byte[10_000]));

        assertEquals(10_000, buffer.capacity());
        assertEquals(0L, buffer.allowance());
    }

    /**
     * Room it already has costs nothing more, so a buffer can refill it with the budget used up.
     */
    @Test
    public void mayRefillItsOwnRoomWithTheBudgetUsedUpTest() {
        fill(MAX);
        budget_.reserve(device_, budget_.remaining(device_));
        assertEquals(0L, buffer_.allowance(), "full, and nothing left to grow into");
        buffer_.acknowledge(READ);
        assertEquals(READ, buffer_.allowance());
    }

    @Test
    public void neverHoldsMoreThanItsLimitTest() {
        fill(MAX);
        assertEquals(0L, buffer_.allowance());
        assertTrue(buffer_.capacity() <= MAX);
    }

    /**
     * Data stays in order through acknowledgements, shrinking and growing.
     */
    @Test
    public void keepsTheUnacknowledgedDataInOrderTest() {
        final byte[] data = new byte[300_000];
        for (int i = 0; i < data.length; i++) {
            data[i] = (byte) (i * 31);
        }

        buffer_.write(Unpooled.wrappedBuffer(data, 0, 200_000));
        buffer_.acknowledge(180_000);
        buffer_.write(Unpooled.wrappedBuffer(data, 200_000, 100_000));
        final byte[] out = new byte[1_000];
        buffer_.getBytes(500, out, 0, out.length);
        assertArrayEquals(Arrays.copyOfRange(data, 180_500, 181_500), out);
        buffer_.getBytes(119_000, out, 0, out.length);

        assertArrayEquals(Arrays.copyOfRange(data, 299_000, 300_000), out);
    }

    /**
     * Data that wraps around the end of the array reads back in order, and survives a resize.
     */
    @Test
    public void readsAcrossTheWrapTest() {
        final byte[] data = new byte[100_000];
        for (int i = 0; i < data.length; i++) {
            data[i] = (byte) (i * 7 + 3);
        }

        buffer_.write(Unpooled.wrappedBuffer(data, 0, 60_000));
        buffer_.acknowledge(50_000);
        // 10,000 bytes held from offset 50,000 of a 64 KiB array: the next 30,000 wrap around.
        buffer_.write(Unpooled.wrappedBuffer(data, 60_000, 30_000));
        assertEquals(SendBuffer.FLOOR, buffer_.capacity());
        final byte[] out = new byte[40_000];
        buffer_.getBytes(0, out, 0, out.length);
        assertArrayEquals(Arrays.copyOfRange(data, 50_000, 90_000), out);

        // Growing moves the wrapped data to the start of the new array, in order.
        buffer_.write(Unpooled.wrappedBuffer(data, 90_000, 10_000));
        buffer_.write(Unpooled.wrappedBuffer(new byte[20_000]));
        assertEquals(2 * SendBuffer.FLOOR, buffer_.capacity());
        final byte[] all = new byte[50_000];
        buffer_.getBytes(0, all, 0, all.length);
        assertArrayEquals(Arrays.copyOfRange(data, 50_000, 100_000), all);
    }

    /**
     * A slow client keeps the buffer full, each ACK freeing a couple of segments for the next read.
     * Nothing may be moved to make room: a buffer that compacted at the end of its array moved up to
     * a megabyte per read, about 190 times slower than this with 2,920-byte ACKs.
     */
    @Test
    public void heldFullMovesNothingTest() {
        fill(MAX);
        final long copied = buffer_.bytesCopied();
        for (int i = 0; i < 10_000; i++) {
            buffer_.acknowledge(2_920);
            buffer_.write(Unpooled.wrappedBuffer(new byte[(int) Math.min(2_920L, buffer_.allowance())]));
        }

        assertEquals(MAX, buffer_.readableBytes());
        assertEquals(MAX, buffer_.capacity());
        assertEquals(copied, buffer_.bytesCopied(), "bytes moved to make room");
    }

    /**
     * Once a server's FIN arrives, epoll reads its socket to the end whatever the allowance, a byte
     * at a time with none left. Grown by each byte, the buffer copied itself whole for each, a
     * megabyte per byte, which kept the loop busy for minutes under fast.com; doubled instead, it
     * overshot the device's share by up to a megabyte. Now the first byte past grows it by that
     * byte (as for a race, below) and the rest wait in the overflow, charged to the drain allowance,
     * not the budget: nothing is copied, and the ring stays as it was.
     */
    @Test
    public void bytesPastTheAllowanceCopyLittleTest() {
        fill(MAX);
        assertEquals(0L, buffer_.allowance());
        final long copied = buffer_.bytesCopied();
        for (int i = 0; i < 1_000; i++) {
            assertTrue(buffer_.write(Unpooled.wrappedBuffer(new byte[] {(byte) i})));
        }

        assertEquals(MAX + 1_000, buffer_.readableBytes());
        assertTrue(buffer_.bytesCopied() - copied <= MAX + 1, "copied " + (buffer_.bytesCopied() - copied));
        assertEquals(MAX + 1, buffer_.capacity(), "grown by a byte, not doubled");
        assertEquals(999, buffer_.overflowBytes());
        assertEquals(buffer_.capacity(), device_.getBuffered(), "the budget is charged for the ring alone");
        assertEquals(999L * (1 + SendBuffer.CHUNK_OVERHEAD), budget_.getDrained(), "the drain for the rest");
        final byte[] tail = new byte[1_000];
        buffer_.getBytes(MAX, tail, 0, tail.length);
        for (int i = 0; i < tail.length; i++) {
            assertEquals((byte) i, tail[i], "in order");
        }

        buffer_.acknowledge(MAX + 1_000);
        assertEquals(SendBuffer.FLOOR, buffer_.capacity());
        assertEquals(0, buffer_.overflowBytes());
        assertEquals(0L, budget_.getDrained());
    }

    /**
     * A server that closed with more in the kernel than the drain allowance holds: the write past it
     * is refused, taking nothing, so the flow can be aborted instead of overshooting.
     */
    @Test
    public void drainPastItsAllowanceIsRefusedTest() {
        fill(MAX);
        final int half = 8 * MAX;
        assertTrue(buffer_.write(Unpooled.wrappedBuffer(new byte[half - SendBuffer.CHUNK_OVERHEAD - 1])));
        final long drained = budget_.getDrained();
        final ByteBuf more = Unpooled.wrappedBuffer(new byte[READ]);
        assertFalse(buffer_.write(more), "half the device's share is the most drained");
        assertEquals(READ, more.readableBytes(), "and nothing was taken");
        assertEquals(drained, budget_.getDrained());

        buffer_.release();
        assertEquals(0L, budget_.getBuffered());
        assertEquals(0L, budget_.getDrained());
    }

    /**
     * Data sent from the ring and the overflow together, and acknowledged partway into a chunk, comes
     * out in order, and each chunk's charge is given back once it is all acknowledged.
     */
    @Test
    public void readsAndAcknowledgesAcrossTheOverflowTest() {
        final byte[] ring = new byte[MAX];
        for (int i = 0; i < ring.length; i++) {
            ring[i] = (byte) i;
        }

        int written = 0;
        while (buffer_.allowance() > 0L) {
            final int length = (int) Math.min(READ, buffer_.allowance());
            buffer_.write(Unpooled.wrappedBuffer(ring, written, length));
            written += length;
        }

        final byte[] past = new byte[3 * READ];
        for (int i = 0; i < past.length; i++) {
            past[i] = (byte) (written + i);
        }

        buffer_.write(Unpooled.wrappedBuffer(past, 0, READ));
        buffer_.write(Unpooled.wrappedBuffer(past, READ, 2 * READ));
        assertEquals(3 * READ, buffer_.overflowBytes());
        final byte[] out = new byte[2 * READ];
        buffer_.getBytes(written - READ, out, 0, out.length);
        for (int i = 0; i < out.length; i++) {
            assertEquals((byte) (written - READ + i), out[i], "byte " + i);
        }

        buffer_.acknowledge(written + READ / 2);
        assertEquals(5 * READ / 2, buffer_.overflowBytes());
        assertEquals(5L * READ / 2 + 2 * SendBuffer.CHUNK_OVERHEAD, budget_.getDrained(), "half the first chunk");
        buffer_.acknowledge(READ / 2);
        assertEquals(2L * READ + SendBuffer.CHUNK_OVERHEAD, budget_.getDrained(), "the first chunk is gone");

        buffer_.getBytes(0, out, 0, out.length);
        assertEquals(past[READ], out[0]);
        assertEquals(past[3 * READ - 1], out[out.length - 1]);
    }

    /**
     * A pull that lost a race for the budget brings in a byte past it (a read buffer can't be empty):
     * the buffer grows by just that byte, so the device is over its share by no more, however full
     * the buffer. Doubling it instead, an empty one to 64 KiB, overshot each device's share.
     */
    @Test
    public void byteLostToARaceOvershootsByOnlyThatByteTest() {
        budget_.reserve(device_, 16L * MAX);
        assertEquals(0L, buffer_.allowance(), "the device's share is used up");
        buffer_.write(Unpooled.wrappedBuffer(new byte[1]));
        assertEquals(1, buffer_.capacity());
        assertEquals(16L * MAX + 1, device_.getBuffered());
        buffer_.acknowledge(1);

        budget_.release(device_, 16L * MAX);

        fill(MAX);
        buffer_.write(Unpooled.wrappedBuffer(new byte[1]));
        assertEquals(MAX + 1, buffer_.capacity(), "a full one too");
        assertEquals(MAX + 1L, device_.getBuffered());
    }

    /**
     * Filled to its limit and drained, over and over: growing (64 KiB to 1 MiB) and shrinking copy
     * about 1.4 bytes for each byte that passes through, a constant, never a megabyte per read.
     */
    @Test
    public void fillingAndDrainingCopiesLittleTest() {
        for (int i = 0; i < 10; i++) {
            fill(MAX);
            while (buffer_.readableBytes() > 0) {
                buffer_.acknowledge(2_920);
            }
        }

        assertTrue(buffer_.bytesCopied() <= 2L * 10L * MAX, "copied " + buffer_.bytesCopied());
    }

    @Test
    public void releaseGivesBackEverythingOnceTest() {
        fill(READ * 3);
        buffer_.release();
        buffer_.trim();
        assertEquals(0L, budget_.getBuffered());
        buffer_.release();
        assertEquals(0L, budget_.getBuffered());
    }

    /**
     * Fills the buffer as a flow's upstream socket would: reads of up to 64 KiB, each no more than
     * the allowance.
     */
    private void fill(
            final int bytes) {
        int left = bytes;
        while (left > 0) {
            final int read = (int) Math.min(Math.min(left, READ), buffer_.allowance());
            final ByteBuf data = Unpooled.wrappedBuffer(new byte[read]);
            buffer_.write(data);
            left -= read;
        }
    }

}
