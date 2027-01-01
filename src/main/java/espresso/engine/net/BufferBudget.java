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

import com.google.common.collect.ImmutableList;
import com.google.common.collect.Maps;
import com.google.common.collect.Sets;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * What the network stack may hold: TCP buffer memory in both directions, in all and per device,
 * open flows per device, and open TCP flows in all, shared between the devices. A device is
 * everything one identity has connected: with up to 4 IKE SAs it can have 4 virtual IPs, and its
 * limits cover them together.
 *
 * <p>Data epoll reads after a server's FIN, whatever the budget (see {@link SendBuffer#write}), is
 * counted apart, against a drain allowance of its own, half the budget, in all and per device.
 * Counted against the budget, a device that had many servers close at once took far more than its
 * share, and every other device's downloads stalled until those flows were gone. Past the drain
 * allowance, the flow is aborted instead. So the heap holds at most one and a half times the
 * budget.
 *
 * <p>A TCP flow that finds no budget left waits for it ({@link #await}): on its device's share
 * if that is what ran out, else on the total. Each is woken once a quarter of the limit it waited
 * on is free again, not on every byte released, so a busy device can't keep every waiting flow of
 * the others spinning.
 *
 * <p>Confined to the event loop.
 */
final class BufferBudget {

    /**
     * An eighth of a device's flows is kept for its TCP, and another for its DNS lookups.
     */
    private static final int KEPT_FRACTION = 8;

    private final long total_;
    private final long perDevice_;
    private final int maxFlowsPerDevice_;
    private final int maxTcpFlows_;
    private final double maxTcpFlowsShare_;
    private final Map<String, Device> devices_;
    private final Set<Waiter> waiting_;
    private long buffered_;
    private long drained_;
    private int tcpFlows_;

    /**
     * What a flow is, for the limits: TCP, a DNS lookup through the gateway, or any other UDP. Port 53
     * of any other server is the last: an app can send there as it likes, and counted as DNS it could
     * take what is kept for the device's real lookups.
     */
    /* package */ enum FlowKind {

        TCP,
        DNS,
        UDP

    }

    /**
     * Something paused until there is budget again: a TCP flow's upstream reads.
     */
    /* package */ interface Waiter {

        void onBudgetAvailable();

    }

    /**
     * One device's share. Each flow gets its device's once, when it opens, and keeps it.
     */
    /* package */ static final class Device {

        private final String name_;
        private final Set<Waiter> waiting_;
        private long buffered_;
        private long drained_;
        private int flows_;
        private int tcpFlows_;
        private int dnsFlows_;

        private Device(
                final String name) {
            waiting_ = Sets.newLinkedHashSet();

            name_ = name;
        }

        /* package */ String getName() {
            return name_;
        }

        /* package */ long getBuffered() {
            return buffered_;
        }

        /* package */ int getFlows() {
            return flows_;
        }

        /* package */ int getTcpFlows() {
            return tcpFlows_;
        }

    }

    /**
     * Creates a budget.
     *
     * <p>{@code total}: the most TCP data held for every device together. {@code perDevice}: the
     * most held for one device; no more than {@code total} applies. {@code maxFlowsPerDevice}: the
     * most TCP plus UDP flows one device may have open. {@code maxTcpFlows}: the most TCP flows every
     * device together may have open, shared between them: each upstream TCP socket can hold kernel
     * memory the budget doesn't see, shared with every other service on the host.
     * {@code maxTcpFlowsShare}: how much of them one device may use when no other has any open, more
     * than 0 and at most 1.
     */
    /* package */ BufferBudget(
            final long total,
            final long perDevice,
            final int maxFlowsPerDevice,
            final int maxTcpFlows,
            final double maxTcpFlowsShare) {
        devices_ = Maps.newHashMap();
        waiting_ = Sets.newLinkedHashSet();

        total_ = total;
        perDevice_ = Math.min(perDevice, total);
        maxFlowsPerDevice_ = maxFlowsPerDevice;
        maxTcpFlows_ = maxTcpFlows;
        maxTcpFlowsShare_ = maxTcpFlowsShare;
    }

    /**
     * The share of the device with this name, created on first use.
     */
    /* package */ Device device(
            final String name) {
        return devices_.computeIfAbsent(name, Device::new);
    }

    /**
     * Counts a new flow for a device, unless it would take the device past its limit, or into what
     * is kept for its other kinds of flow, or, for TCP, past its share of every device's TCP flows.
     *
     * <p>Returns false if the flow may not open.
     */
    /* package */ boolean openFlow(
            final Device device,
            final FlowKind kind) {
        if (device.flows_ + keptForOthers(device, kind) >= maxFlowsPerDevice_
                || kind == FlowKind.TCP && !hasTcpShare(device)) {
            return false;
        }

        device.flows_++;
        if (kind == FlowKind.TCP) {
            device.tcpFlows_++;
            tcpFlows_++;
        } else if (kind == FlowKind.DNS) {
            device.dnsFlows_++;
        }

        return true;
    }

    /* package */ void closeFlow(
            final Device device,
            final FlowKind kind) {
        if (device.flows_ > 0) {
            device.flows_--;
            if (kind == FlowKind.TCP) {
                device.tcpFlows_ = Math.max(0, device.tcpFlows_ - 1);
                tcpFlows_ = Math.max(0, tcpFlows_ - 1);
            } else if (kind == FlowKind.DNS) {
                device.dnsFlows_ = Math.max(0, device.dnsFlows_ - 1);
            }
        }

        forgetIfIdle(device);
    }

    /**
     * Every device's open TCP flows together.
     */
    /* package */ int getTcpFlows() {
        return tcpFlows_;
    }

    /**
     * How much more a device may buffer now: the smaller of what is left of its share and of the
     * total. Zero or less when either is used up.
     */
    /* package */ long remaining(
            final Device device) {
        return Math.min(total_ - buffered_, perDevice_ - device.buffered_);
    }

    /**
     * Counts data held for a device. Callers check {@link #remaining} first; data already
     * accepted is counted even past it.
     */
    /* package */ void reserve(
            final Device device,
            final long bytes) {
        device.buffered_ += bytes;
        buffered_ += bytes;
    }

    /**
     * Stops counting data held for a device, and wakes whatever waited on what this frees.
     */
    /* package */ void release(
            final Device device,
            final long bytes) {
        final long released = Math.min(bytes, device.buffered_);
        device.buffered_ -= released;
        buffered_ = Math.max(0L, buffered_ - released);
        if (!device.waiting_.isEmpty() && perDevice_ - device.buffered_ >= perDevice_ / 4) {
            wake(device.waiting_);
        }

        if (!waiting_.isEmpty() && total_ - buffered_ >= total_ / 4) {
            wake(waiting_);
        }

        forgetIfIdle(device);
    }

    /**
     * Counts data drained from a socket whose server closed it, past the budget, unless the drain
     * allowance (half the budget), the device's or the total, can't take it all.
     *
     * <p>Returns false, counting nothing, if it can't.
     */
    /* package */ boolean reserveDrained(
            final Device device,
            final long bytes) {
        if (drained_ + bytes > total_ / 2 || device.drained_ + bytes > perDevice_ / 2) {
            return false;
        }

        device.drained_ += bytes;
        drained_ += bytes;

        return true;
    }

    /**
     * Stops counting drained data, once the client has acknowledged it or its flow is gone.
     */
    /* package */ void releaseDrained(
            final Device device,
            final long bytes) {
        final long released = Math.min(bytes, device.drained_);
        device.drained_ -= released;
        drained_ = Math.max(0L, drained_ - released);
        forgetIfIdle(device);
    }

    /**
     * Pauses a waiter until there is budget again for its device: on the device's share if that is
     * used up, else on the total.
     */
    /* package */ void await(
            final Device device,
            final Waiter waiter) {
        device.waiting_.remove(waiter);
        waiting_.remove(waiter);
        if (perDevice_ - device.buffered_ <= 0L) {
            device.waiting_.add(waiter);
        } else {
            waiting_.add(waiter);
        }
    }

    /**
     * Forgets a waiter that is gone, e.g. a closed flow.
     */
    /* package */ void forget(
            final Device device,
            final Waiter waiter) {
        device.waiting_.remove(waiter);
        waiting_.remove(waiter);
        forgetIfIdle(device);
    }

    /**
     * All data held now, for every device: within the budget and drained past it.
     */
    /* package */ long getBuffered() {
        return buffered_ + drained_;
    }

    /**
     * The data held now that was drained from closed sockets past the budget, for every device.
     */
    /* package */ long getDrained() {
        return drained_;
    }

    /**
     * The devices holding data, flows or waiters now.
     */
    /* package */ int getDevices() {
        return devices_.size();
    }

    /**
     * How many of a device's free flows a new one of this kind must leave: what its TCP and its DNS
     * have yet to use of their own.
     */
    private int keptForOthers(
            final Device device,
            final FlowKind kind) {
        final int kept = maxFlowsPerDevice_ / KEPT_FRACTION;
        final int forTcp = kind == FlowKind.TCP ? 0 : Math.max(0, kept - device.tcpFlows_);
        final int forDns = kind == FlowKind.DNS ? 0 : Math.max(0, kept - device.dnsFlows_);

        return forTcp + forDns;
    }

    /**
     * Whether a device may open another TCP flow: only while it has fewer than a multiple of what is
     * still free for every device, {@code share / (1 - share)}. At a share of 0.75 that is 3 times:
     * one device alone stops at three quarters of them, two at three sevenths each, and so on: it
     * takes four or five, each opening all it can, to leave none for the next. At 1 there is no limit
     * but the total.
     */
    private boolean hasTcpShare(
            final Device device) {
        final int free = maxTcpFlows_ - tcpFlows_;
        // Multiplied out, so a share of 1 doesn't divide by zero.
        return device.tcpFlows_ * (1.0 - maxTcpFlowsShare_) < free * maxTcpFlowsShare_;
    }

    private static void wake(
            final Set<Waiter> waiting) {
        // A woken waiter that still finds no budget waits again: copy first.
        final List<Waiter> woken = ImmutableList.copyOf(waiting);
        waiting.clear();
        woken.forEach(Waiter::onBudgetAvailable);
    }

    private void forgetIfIdle(
            final Device device) {
        if (device.flows_ == 0 && device.buffered_ == 0L && device.drained_ == 0L && device.waiting_.isEmpty()) {
            devices_.remove(device.name_, device);
        }
    }

}
