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

import com.google.common.collect.Lists;
import com.google.common.util.concurrent.ThreadFactoryBuilder;
import espresso.engine.ike.sa.ChildSa;
import espresso.engine.ike.sa.IkeSa;
import espresso.engine.loop.NettyLoop;
import espresso.engine.metrics.Protocol;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.annotation.Nullable;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * One crypto thread: seals and opens ESP for the Child SAs pinned to it. The event loop queues
 * work and hands it over in one batch per loop iteration; the crypto thread hands the results
 * back the same way, and the loop does everything else with them.
 */
final class CryptoThread {

    private static final Logger LOG = LoggerFactory.getLogger(CryptoThread.class);

    /**
     * The most packets waiting on one crypto thread. Past it they are dropped, like a full socket
     * buffer would (TCP inside retransmits), rather than queued without bound.
     */
    private static final int MAX_CRYPTO_BACKLOG = 8_192;

    /**
     * The most bytes waiting on one crypto thread, whatever the packet count: 16 MB, a few
     * seconds of a small host's crypto at full speed (see {@link CryptoBacklog}).
     */
    private static final long MAX_CRYPTO_BACKLOG_BYTES = 16L * 1024 * 1024;

    private final VpnDatapath datapath_;
    private final NettyLoop loop_;
    private final ExecutorService executor_;
    private final CryptoBacklog backlog_;

    // Event loop only.
    private List<Inbound> inbound_;
    private List<Outbound> outbound_;
    private boolean flushScheduled_;

    /* package */ CryptoThread(
            final VpnDatapath datapath,
            final NettyLoop loop,
            final int index) {
        datapath_ = datapath;
        loop_ = loop;
        backlog_ = new CryptoBacklog(MAX_CRYPTO_BACKLOG, MAX_CRYPTO_BACKLOG_BYTES);
        inbound_ = Lists.newArrayList();
        outbound_ = Lists.newArrayList();

        executor_ = Executors.newSingleThreadExecutor(new ThreadFactoryBuilder()
                .setNameFormat("espresso-crypto-" + index)
                .setDaemon(true)
                .build());
    }

    /* package */ void queueOpen(
            final ChildSa child,
            final byte[] packet,
            final InetSocketAddress source) {
        if (reserve(packet.length)) {
            inbound_.add(new Inbound(child, packet, source));
            scheduleFlush();
        }
    }

    /* package */ void queueSeal(
            final IkeSa sa,
            final ChildSa child,
            final byte[] packet) {
        if (reserve(packet.length)) {
            outbound_.add(new Outbound(sa, child, packet));
            scheduleFlush();
        }
    }

    /* package */ void stop() {
        executor_.shutdownNow();
        try {
            executor_.awaitTermination(VpnServer.CALL_TIMEOUT_MILLIS, TimeUnit.MILLISECONDS);
        } catch (final InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private boolean reserve(
            final int length) {
        if (!backlog_.reserve(length)) {
            datapath_.getCounters().countCryptoDropped();
            return false;
        }

        return true;
    }

    /**
     * Hands this iteration's packets over once the loop has read what it can, so a burst
     * crosses threads as one batch rather than packet by packet.
     */
    private void scheduleFlush() {
        if (!flushScheduled_) {
            flushScheduled_ = true;
            loop_.execute(this::flush);
        }
    }

    private void flush() {
        flushScheduled_ = false;
        final List<Inbound> inbound = inbound_;
        final List<Outbound> outbound = outbound_;
        inbound_ = Lists.newArrayList();
        outbound_ = Lists.newArrayList();
        final long bytes = inbound.stream().mapToLong(job -> job.packet().length).sum()
                + outbound.stream().mapToLong(job -> job.packet().length).sum();
        try {
            executor_.execute(() -> process(inbound, outbound, bytes));
        } catch (final RejectedExecutionException e) {
            // Shutting down.
            backlog_.release(inbound.size() + outbound.size(), bytes);
        }
    }

    /**
     * On the crypto thread.
     */
    private void process(
            final List<Inbound> inbound,
            final List<Outbound> outbound,
            final long bytes) {
        final List<OpenedPacket> opened = Lists.newArrayListWithCapacity(inbound.size());
        for (final Inbound job : inbound) {
            try {
                final ChildSa.Opened packet = datapath_.open(job.child(), job.packet());
                if (packet != null) {
                    opened.add(new OpenedPacket(job.child(), packet, job.source()));
                }
            } catch (final RuntimeException e) {
                datapath_.getCounters().countMalformed();
                LOG.warn("Failed to open ESP from {}", job.source(), e);
            }
        }

        final List<SealedPacket> sealed = Lists.newArrayListWithCapacity(outbound.size());
        for (final Outbound job : outbound) {
            try {
                final byte[] esp = job.child().seal(job.packet());
                if (esp != null) {
                    sealed.add(new SealedPacket(job.sa(), esp, job.packet().length,
                            Protocol.of(job.packet(), false)));
                }
            } catch (final RuntimeException e) {
                datapath_.getCounters().countSendDropped();
                LOG.warn("Failed to seal ESP for {}", job.sa(), e);
            }
        }

        backlog_.release(inbound.size() + outbound.size(), bytes);
        if (opened.isEmpty() && sealed.isEmpty()) {
            return;
        }

        try {
            loop_.execute(() -> deliver(opened, sealed));
        } catch (final RejectedExecutionException e) {
            // Shutting down.
        }
    }

    /**
     * Back on the event loop.
     */
    private void deliver(
            final List<OpenedPacket> opened,
            final List<SealedPacket> sealed) {
        for (final OpenedPacket packet : opened) {
            try {
                datapath_.afterOpen(packet.child(), packet.opened(), packet.source());
            } catch (final RuntimeException e) {
                datapath_.getCounters().countMalformed();
                LOG.warn("Failed to handle ESP from {}", packet.source(), e);
            }
        }

        for (final SealedPacket packet : sealed) {
            datapath_.sendSealed(packet.sa(), packet.esp(), packet.length(), packet.protocol());
        }
    }

    private record Inbound(
            ChildSa child,
            byte[] packet,
            InetSocketAddress source) {

        private Inbound {
            checkNotNull(child, "Child cannot be null.");
            checkNotNull(packet, "Packet cannot be null.");
            checkNotNull(source, "Source cannot be null.");
        }

    }

    private record Outbound(
            IkeSa sa,
            ChildSa child,
            byte[] packet) {

        private Outbound {
            checkNotNull(sa, "SA cannot be null.");
            checkNotNull(child, "Child cannot be null.");
            checkNotNull(packet, "Packet cannot be null.");
        }

    }

    private record OpenedPacket(
            ChildSa child,
            @Nullable ChildSa.Opened opened,
            InetSocketAddress source) {

        private OpenedPacket {
            checkNotNull(child, "Child cannot be null.");
            checkNotNull(source, "Source cannot be null.");
        }

    }

    private record SealedPacket(
            IkeSa sa,
            byte[] esp,
            int length,
            Protocol protocol) {

        private SealedPacket {
            checkNotNull(sa, "SA cannot be null.");
            checkNotNull(esp, "Esp cannot be null.");
            checkNotNull(protocol, "Protocol cannot be null.");
        }

    }

}
