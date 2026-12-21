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

package espresso.components.vpn;

import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * What waits on one crypto thread, in packets and in bytes, each capped: past either, packets are
 * dropped, as a full socket buffer would drop them (TCP inside retransmits), rather than queued
 * until the heap runs out. Bytes matter as much as packets: a flood of the largest datagrams for
 * a known SPI (sent in the clear, so anyone who saw one packet knows it) would otherwise queue
 * the packet cap's worth of 64 KB each.
 *
 * <p>{@link #reserve} on the event loop only, {@link #release} from either thread: only the loop
 * adds, so the caps can't be overshot.
 */
/* package */ final class CryptoBacklog {

    private final int maxPackets_;
    private final long maxBytes_;

    private final AtomicInteger packets_;
    private final AtomicLong bytes_;

    /* package */ CryptoBacklog(
            final int maxPackets,
            final long maxBytes) {
        packets_ = new AtomicInteger();
        bytes_ = new AtomicLong();

        maxPackets_ = maxPackets;
        maxBytes_ = maxBytes;
    }

    /**
     * Counts a packet of {@code length} bytes as waiting, if there's room for it.
     */
    /* package */ boolean reserve(
            final int length) {
        if (packets_.get() >= maxPackets_ || bytes_.get() + length > maxBytes_) {
            return false;
        }

        packets_.incrementAndGet();
        bytes_.addAndGet(length);

        return true;
    }

    /* package */ void release(
            final int packets,
            final long bytes) {
        packets_.addAndGet(-packets);
        bytes_.addAndGet(-bytes);
    }

    /* package */ int packets() {
        return packets_.get();
    }

    /* package */ long bytes() {
        return bytes_.get();
    }

}
