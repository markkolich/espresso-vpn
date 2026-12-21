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
 * and each device's open flows. A device is everything one identity has connected: with up to 4
 * IKE SAs it can have 4 virtual IPs, and its limits cover them together.
 *
 * <p>A TCP flow that finds no budget left waits for it ({@link #await}): on its device's share
 * if that is what ran out, else on the total. Each is woken once a quarter of the limit it waited
 * on is free again, not on every byte released, so a busy device can't keep every waiting flow of
 * the others spinning.
 *
 * <p>Confined to the event loop.
 */
final class BufferBudget {

    private final long total_;
    private final long perDevice_;
    private final int maxFlowsPerDevice_;
    private final Map<String, Device> devices_;
    private final Set<Waiter> waiting_;
    private long buffered_;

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
        private int flows_;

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

    }

    /**
     * Creates a budget.
     *
     * <p>{@code total}: the most TCP data held for every device together. {@code perDevice}: the
     * most held for one device; no more than {@code total} applies. {@code maxFlowsPerDevice}: the
     * most TCP plus UDP flows one device may have open.
     */
    /* package */ BufferBudget(
            final long total,
            final long perDevice,
            final int maxFlowsPerDevice) {
        devices_ = Maps.newHashMap();
        waiting_ = Sets.newLinkedHashSet();

        total_ = total;
        perDevice_ = Math.min(perDevice, total);
        maxFlowsPerDevice_ = maxFlowsPerDevice;
    }

    /**
     * The share of the device with this name, created on first use.
     */
    /* package */ Device device(
            final String name) {
        return devices_.computeIfAbsent(name, Device::new);
    }

    /**
     * Counts a new flow for a device, unless it is at its limit.
     *
     * <p>Returns false if the device already has as many flows open as it may.
     */
    /* package */ boolean openFlow(
            final Device device) {
        if (device.flows_ >= maxFlowsPerDevice_) {
            return false;
        }

        device.flows_++;
        return true;
    }

    /* package */ void closeFlow(
            final Device device) {
        if (device.flows_ > 0) {
            device.flows_--;
        }

        forgetIfIdle(device);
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
     * All data held now, for every device.
     */
    /* package */ long getBuffered() {
        return buffered_;
    }

    /**
     * The devices holding data, flows or waiters now.
     */
    /* package */ int getDevices() {
        return devices_.size();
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
        if (device.flows_ == 0 && device.buffered_ == 0L && device.waiting_.isEmpty()) {
            devices_.remove(device.name_, device);
        }
    }

}
