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
import com.google.common.collect.ImmutableSet;
import com.google.common.collect.Lists;
import com.google.common.collect.Maps;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelFuture;
import io.netty.channel.socket.DatagramPacket;
import io.netty.channel.unix.Errors.NativeIoException;
import io.netty.channel.unix.SegmentedDatagramPacket;

import javax.annotation.Nullable;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;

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
 * GSO allows. Order is kept, but for a run sent again (below). Confined to the channel's event
 * loop; from another thread a datagram is written and flushed at once.
 *
 * <p>The kernel refuses a whole run ({@link #GSO_REFUSALS}) when it has learned that the path to
 * its address takes smaller packets than the run's, where it would send the same datagrams one by one
 * in IP fragments. So a refused run's datagrams are sent again singly, and that address gets no
 * more runs for {@link #GSO_PAUSE_NANOS}: lost instead, TCP inside the tunnel resent them in
 * another run, and a download stalled for as long as the kernel remembered the path.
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

    /**
     * How long an address that had a run refused gets single datagrams only. Trying again sooner
     * than the kernel forgets a path (10 minutes) costs one more refused run, sent again at once.
     */
    private static final long GSO_PAUSE_NANOS = TimeUnit.MINUTES.toNanos(1L);

    /**
     * The most addresses remembered as refusing runs; past it, the one paused longest ago gets
     * them again.
     */
    private static final int MAX_PAUSED = 256;

    /**
     * The errors, as Netty gives them (negative), that say a run can't go with GSO though its
     * datagrams may go singly: Linux's EMSGSIZE, or EINVAL on older kernels, for segments the path
     * is too small for, and EIO for a route GSO can't be used on. Any other failure, such as an
     * unreachable network, would fail each of them too.
     */
    private static final Set<Integer> GSO_REFUSALS = ImmutableSet.of(-90, -22, -5);

    private final Channel channel_;
    private final boolean gso_;
    private final List<Datagram> pending_;
    // When each address that had a run refused was paused, on System.nanoTime(), oldest first.
    private final Map<InetAddress, Long> paused_;
    private boolean flushScheduled_;
    private long gsoSends_;
    private long gsoDatagrams_;
    private long gsoRefused_;

    /**
     * What UDP GSO has done so far: whether it is in use, and how well it batches.
     *
     * <p>{@code sends}: the runs the kernel took. {@code datagrams}: the datagrams they carried.
     * {@code refused}: the runs it refused, whose datagrams were sent again singly.
     */
    public record GsoStats(
            long sends,
            long datagrams,
            long refused) {

    }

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
        paused_ = Maps.newLinkedHashMap();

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
     * What UDP GSO has done so far. Read on the event loop.
     */
    public GsoStats getGsoStats() {
        return new GsoStats(gsoSends_, gsoDatagrams_, gsoRefused_);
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
            batch.forEach(this::writeSingle);
        } else {
            for (final Run run : runs(batch, MAX_SEGMENTS, MAX_RUN_BYTES, MAX_SEGMENT_BYTES)) {
                final List<Datagram> datagrams = batch.subList(run.from(), run.from() + run.count());
                final InetSocketAddress to = datagrams.get(0).to();
                if (run.count() == 1 || isPaused(to)) {
                    datagrams.forEach(this::writeSingle);
                } else {
                    writeRun(datagrams);
                }
            }
        }

        channel_.flush();
    }

    private void writeSingle(
            final Datagram datagram) {
        channel_.write(new DatagramPacket(Unpooled.wrappedBuffer(datagram.data()), datagram.to()),
                channel_.voidPromise());
    }

    private void writeRun(
            final List<Datagram> run) {
        final Datagram first = run.get(0);
        int bytes = 0;
        for (final Datagram datagram : run) {
            bytes += datagram.data().length;
        }

        final ByteBuf content = channel_.alloc().directBuffer(bytes);
        for (final Datagram datagram : run) {
            content.writeBytes(datagram.data());
        }

        final ChannelFuture written = channel_.write(new SegmentedDatagramPacket(content, first.data().length,
                first.to()));
        written.addListener(future -> onRunWritten(run, future.cause()));
    }

    /**
     * Counts a run the kernel took, or sends the datagrams of one it refused again, singly. A run
     * that failed for another reason is dropped, as a single datagram would be.
     *
     * <p>Netty calls this from inside the transport's write loop, which is safe to write from: these
     * datagrams are added to the queue it is working through, its guard against being entered twice
     * turns the flush into marking them ready, and the same loop then sends them.
     */
    private void onRunWritten(
            final List<Datagram> run,
            @Nullable final Throwable failure) {
        if (failure == null) {
            gsoSends_++;
            gsoDatagrams_ += run.size();
            return;
        }

        if (!isGsoRefusal(failure)) {
            channel_.pipeline().fireExceptionCaught(failure);
            return;
        }

        gsoRefused_++;
        final InetSocketAddress to = run.get(0).to();
        pause(to);
        run.forEach(this::writeSingle);
        channel_.flush();
    }

    private static boolean isGsoRefusal(
            final Throwable failure) {
        return failure instanceof NativeIoException e && GSO_REFUSALS.contains(e.expectedErr());
    }

    private void pause(
            final InetSocketAddress to) {
        final InetAddress address = to.getAddress();
        // Removed first, so an address paused again goes to the end.
        paused_.remove(address);
        if (paused_.size() >= MAX_PAUSED) {
            final InetAddress oldest = paused_.keySet().iterator().next();
            paused_.remove(oldest);
        }

        paused_.put(address, System.nanoTime());
    }

    private boolean isPaused(
            final InetSocketAddress to) {
        final InetAddress address = to.getAddress();
        final Long pausedAt = paused_.get(address);
        if (pausedAt == null) {
            return false;
        }

        if (System.nanoTime() - pausedAt < GSO_PAUSE_NANOS) {
            return true;
        }

        paused_.remove(address);

        return false;
    }

}
