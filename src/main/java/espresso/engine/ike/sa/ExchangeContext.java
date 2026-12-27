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

package espresso.engine.ike.sa;

import com.google.common.collect.ImmutableList;
import espresso.engine.crypto.PacketCipher;
import espresso.engine.crypto.PrfAlgorithm;
import espresso.engine.ike.payload.TsPayload;
import espresso.engine.ike.sa.IkeResponder.Closed;
import espresso.engine.ike.sa.IkeResponder.Listener;
import espresso.engine.ike.sa.IkeResponder.Settings;
import espresso.engine.ike.sa.IkeResponder.Stats;
import espresso.engine.ike.sa.IkeResponder.Transport;
import espresso.engine.loop.Scheduler;
import espresso.engine.net.AddressPool;
import espresso.util.Logs;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetSocketAddress;
import java.util.List;
import java.util.function.IntConsumer;

/**
 * What the exchanges of an {@link IkeResponder} share: its settings, SAs, address pool, transport,
 * clock, listener and counters, and what any of them may do to an SA: add a Child SA, limit a
 * client's IKE SAs, watch for idleness, close or delete it, or drop a message. Confined to the
 * event loop.
 */
final class ExchangeContext {

    private static final Logger LOG = LoggerFactory.getLogger(ExchangeContext.class);

    /**
     * Each authenticated client may hold this many IKE SAs (counting ones just replaced by a
     * rekey); connecting again past it removes the oldest, so one client cannot drain the pool.
     */
    private static final int MAX_IKE_SAS_PER_CLIENT = 4;

    private final Settings settings_;
    private final SaRegistry registry_;
    private final AddressPool pool_;
    private final Transport transport_;
    private final Scheduler scheduler_;
    private final IntConsumer clientGone_;
    private final Listener listener_;
    private final Stats stats_;
    private final KnownSources knownSources_;

    /* package */ ExchangeContext(
            final Settings settings,
            final SaRegistry registry,
            final AddressPool pool,
            final Transport transport,
            final Scheduler scheduler,
            final IntConsumer clientGone,
            final Listener listener,
            final Stats stats) {
        settings_ = settings;
        registry_ = registry;
        pool_ = pool;
        transport_ = transport;
        scheduler_ = scheduler;
        clientGone_ = clientGone;
        listener_ = listener;
        stats_ = stats;
        knownSources_ = new KnownSources();
    }

    /* package */ Settings getSettings() {
        return settings_;
    }

    /* package */ SaRegistry getRegistry() {
        return registry_;
    }

    /* package */ AddressPool getPool() {
        return pool_;
    }

    /* package */ Transport getTransport() {
        return transport_;
    }

    /* package */ Scheduler getScheduler() {
        return scheduler_;
    }

    /* package */ Listener getListener() {
        return listener_;
    }

    /* package */ Stats getStats() {
        return stats_;
    }

    /**
     * The sources devices have logged in from: IKE_AUTH adds to them, IKE_SA_INIT's rationing
     * reads them.
     */
    /* package */ KnownSources getKnownSources() {
        return knownSources_;
    }

    /* package */ void drop(
            final String reason,
            final InetSocketAddress peer) {
        stats_.countDropped();
        LOG.debug("Dropped IKE message from {}: {}", peer, reason);
    }

    /**
     * Deletes an IKE SA and its Child SAs, releasing its virtual IP unless a rekeyed replacement
     * now owns it.
     */
    /* package */ void delete(
            final IkeSa sa) {
        if (sa.getState() == IkeSa.State.DELETED) {
            return;
        }

        // Nothing scheduled may keep a deleted SA (and what it holds) in memory.
        sa.cancelTimers();
        sa.setState(IkeSa.State.DELETED);
        if (registry_.remove(sa)) {
            pool_.release(sa.getVirtualIp());
            clientGone_.accept(sa.getVirtualIp());
        }
    }

    /**
     * Deletes an established IKE SA the client will notice is gone, and tells the listener.
     */
    /* package */ void close(
            final IkeSa sa,
            final Closed reason) {
        final boolean established = sa.getState() == IkeSa.State.ESTABLISHED;
        delete(sa);
        if (established) {
            listener_.closed(sa, reason);
        }
    }

    /* package */ void removeChild(
            final IkeSa sa,
            final ChildSa child) {
        if (sa.getChildren().remove(child)) {
            registry_.removeChild(child);
        } else if (child.getOwner() != sa && child.getOwner().getChildren().remove(child)) {
            // Moved to a replacement IKE SA by a rekey since this was scheduled.
            registry_.removeChild(child);
        }
    }

    /* package */ void scheduleIdleCheck(
            final IkeSa sa) {
        final long timeout = settings_.idleTimeoutMillis();
        sa.setIdleTimer(scheduler_.schedule(timeout, new Runnable() {
            @Override
            public void run() {
                if (sa.getState() != IkeSa.State.ESTABLISHED) {
                    return;
                }

                final long idle = scheduler_.now() - sa.getLastSeen();
                if (idle >= timeout) {
                    LOG.info("{} idle for {}s; removing", sa, idle / 1000L);
                    close(sa, Closed.TIMED_OUT);
                } else {
                    sa.setIdleTimer(scheduler_.schedule(timeout - idle, this));
                }
            }
        }));
    }

    /**
     * Keeps one client from holding more than {@link #MAX_IKE_SAS_PER_CLIENT} IKE SAs (each with
     * its own virtual IP) by removing its oldest.
     */
    /* package */ void enforceSaLimit(
            final IkeSa sa,
            final String identity) {
        final List<IkeSa> others = registry_.findActive(identity).stream()
                .filter(other -> other != sa)
                .collect(ImmutableList.toImmutableList());
        for (int i = 0; i <= others.size() - MAX_IKE_SAS_PER_CLIENT; i++) {
            LOG.info("{} has too many IKE SAs; removing its oldest, {}", Logs.safe(identity), others.get(i));
            close(others.get(i), Closed.REPLACED);
        }
    }

    /* package */ ChildSa newChild(
            final IkeSa sa,
            final ChildSuite suite,
            final int outboundSpi,
            final byte[] sharedSecret,
            final byte[] nonceI,
            final byte[] nonceR,
            final TsPayload tsi,
            final TsPayload tsr) {
        final PrfAlgorithm prf = sa.getSuite().prf();
        final byte[] skD = sa.getKeys().skD();
        final PacketCipher[] ciphers = ChildSa.deriveCiphers(prf, skD, suite, sharedSecret, nonceI, nonceR);
        final ChildSa child = new ChildSa(sa, registry_.newInboundSpi(), outboundSpi, suite, ciphers[0],
                ciphers[1], tsi, tsr, scheduler_.now());
        sa.getChildren().add(child);
        registry_.addChild(child);
        LOG.debug("Child SA {}/{} for {}: {}", String.format("%08x", child.getInboundSpi()),
                String.format("%08x", outboundSpi), sa.getIdentity(), suite);

        return child;
    }

}
