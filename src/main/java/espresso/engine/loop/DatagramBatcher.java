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

import com.google.common.collect.ImmutableList;
import com.google.common.collect.Lists;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.socket.DatagramPacket;
import io.netty.channel.unix.SegmentedDatagramPacket;

import java.net.InetSocketAddress;
import java.util.List;

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * Sends datagrams in batches: those queued during one event-loop task go out after it, in as
 * few system calls as the transport allows. With epoll, the batch is one {@code sendmmsg}, and
 * with UDP GSO (Linux 4.18+) each run of equal-sized datagrams to the same address is a single
 * entry in it that the kernel splits into packets ({@code UDP_SEGMENT}), so a burst of ESP for a
 * download crosses the socket and the UDP and IP layers once. Elsewhere each datagram is written
 * as is, flushed once.
 *
 * <p>A run is at most {@link #MAX_SEGMENTS} datagrams and {@link #MAX_RUN_BYTES}, and only of
 * datagrams that fit one Ethernet frame ({@link #MAX_SEGMENT_BYTES}); its last may be shorter, as
 * GSO allows. Order is kept. Confined to the channel's event loop; from another thread a
 * datagram is written and flushed at once.
 */
public final class DatagramBatcher {

    /**
     * Linux's UDP_MAX_SEGMENTS.
     */
    /* package */ static final int MAX_SEGMENTS = 64;

    /**
     * The payload of one GSO send, below the 64 KiB an IP packet can carry with its headers.
     */
    /* package */ static final int MAX_RUN_BYTES = 65_000;

    /**
     * The largest UDP payload in one 1500-byte Ethernet frame: GSO cannot send anything that
     * would need IP fragmentation, such as a large IKE message.
     */
    /* package */ static final int MAX_SEGMENT_BYTES = 1472;

    private final Channel channel_;
    private final boolean gso_;
    private final List<Datagram> pending_;
    private boolean flushScheduled_;
    private long gsoSends_;
    private long gsoDatagrams_;

    /**
     * A datagram waiting to go.
     *
     * <p>{@code data}: the payload. {@code to}: where it goes.
     */
    /* package */ record Datagram(
            byte[] data,
            InetSocketAddress to) {

        /* package */ Datagram {
            checkNotNull(data, "Data cannot be null.");
            checkNotNull(to, "To cannot be null.");
        }

    }

    /**
     * Consecutive datagrams sent together: one, or a GSO run of {@code count} that share a
     * destination and a segment size (the first's), the last possibly shorter.
     *
     * <p>{@code from}: the index of the first. {@code count}: how many.
     */
    /* package */ record Run(
            int from,
            int count) {

    }

    /**
     * Sends on {@code channel}.
     *
     * <p>{@code channel}: the datagram channel to send on. {@code gso}: whether to send runs with
     * UDP GSO: the channel is epoll's and the kernel supports it.
     */
    public DatagramBatcher(
            final Channel channel,
            final boolean gso) {
        pending_ = Lists.newArrayList();

        channel_ = channel;
        gso_ = gso;
    }

    public void send(
            final byte[] data,
            final InetSocketAddress to) {
        if (!channel_.eventLoop().inEventLoop()) {
            channel_.writeAndFlush(new DatagramPacket(Unpooled.wrappedBuffer(data), to));
            return;
        }

        pending_.add(new Datagram(data, to));
        if (!flushScheduled_) {
            flushScheduled_ = true;
            channel_.eventLoop().execute(this::flush);
        }
    }

    /**
     * GSO sends so far, and the datagrams they carried: whether UDP GSO is in use, and how well
     * it batches. Read on the event loop.
     */
    public long getGsoSends() {
        return gsoSends_;
    }

    public long getGsoDatagrams() {
        return gsoDatagrams_;
    }

    /**
     * Splits a batch into runs for GSO, in order: each starts with a datagram of at most
     * {@code maxSegmentBytes} and takes the datagrams after it to the same address of the same
     * size, plus one shorter one to end on, up to {@code maxSegments} and {@code maxRunBytes}.
     */
    /* package */ static List<Run> runs(
            final List<Datagram> batch,
            final int maxSegments,
            final int maxRunBytes,
            final int maxSegmentBytes) {
        final ImmutableList.Builder<Run> runs = ImmutableList.builder();
        int from = 0;
        while (from < batch.size()) {
            final Datagram first = batch.get(from);
            final int segment = first.data().length;
            int count = 1;
            if (segment > 0 && segment <= maxSegmentBytes) {
                int bytes = segment;
                while (from + count < batch.size() && count < maxSegments) {
                    final Datagram next = batch.get(from + count);
                    final int length = next.data().length;
                    if (!next.to().equals(first.to()) || length == 0 || length > segment
                            || bytes + length > maxRunBytes) {
                        break;
                    }

                    count++;
                    bytes += length;
                    if (length < segment) {
                        // A shorter datagram can only end a run.
                        break;
                    }
                }
            }

            runs.add(new Run(from, count));
            from += count;
        }

        return runs.build();
    }

    private void flush() {
        flushScheduled_ = false;
        if (pending_.isEmpty()) {
            return;
        }

        final List<Datagram> batch = ImmutableList.copyOf(pending_);
        pending_.clear();
        if (!gso_) {
            for (final Datagram datagram : batch) {
                channel_.write(new DatagramPacket(Unpooled.wrappedBuffer(datagram.data()), datagram.to()),
                        channel_.voidPromise());
            }
        } else {
            for (final Run run : runs(batch, MAX_SEGMENTS, MAX_RUN_BYTES, MAX_SEGMENT_BYTES)) {
                writeRun(batch, run);
            }
        }

        channel_.flush();
    }

    private void writeRun(
            final List<Datagram> batch,
            final Run run) {
        final Datagram first = batch.get(run.from());
        if (run.count() == 1) {
            channel_.write(new DatagramPacket(Unpooled.wrappedBuffer(first.data()), first.to()),
                    channel_.voidPromise());
            return;
        }

        int bytes = 0;
        for (int i = run.from(); i < run.from() + run.count(); i++) {
            bytes += batch.get(i).data().length;
        }

        final ByteBuf content = channel_.alloc().directBuffer(bytes);
        for (int i = run.from(); i < run.from() + run.count(); i++) {
            final byte[] data = batch.get(i).data();
            content.writeBytes(data);
        }

        channel_.write(new SegmentedDatagramPacket(content, first.data().length, first.to()),
                channel_.voidPromise());
        gsoSends_++;
        gsoDatagrams_ += run.count();
    }

}
