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

import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class BufferBudgetTest {

    private static final long TOTAL = 1_000L;
    private static final long PER_DEVICE = 400L;

    private final BufferBudget budget_;

    public BufferBudgetTest() {
        budget_ = new BufferBudget(TOTAL, PER_DEVICE, 3, 1024);
    }

    /**
     * Counts how often it is woken. Like a flow, it may wait again when woken.
     */
    private static final class Waiter implements BufferBudget.Waiter {

        private final AtomicInteger woken_;

        private Waiter() {
            woken_ = new AtomicInteger();
        }

        @Override
        public void onBudgetAvailable() {
            woken_.incrementAndGet();
        }

        private int woken() {
            return woken_.get();
        }

    }

    @Test
    public void eachDeviceIsHeldToItsShareWhileOthersStillHaveRoomTest() {
        final BufferBudget.Device alice = budget_.device("alice");
        final BufferBudget.Device bob = budget_.device("bob");
        assertEquals(PER_DEVICE, budget_.remaining(alice));

        budget_.reserve(alice, 300L);
        assertEquals(100L, budget_.remaining(alice));
        assertEquals(PER_DEVICE, budget_.remaining(bob), "alice's data doesn't count against bob's share");
        budget_.reserve(alice, 150L);
        assertEquals(-50L, budget_.remaining(alice), "data already accepted is counted past the share");
        assertEquals(PER_DEVICE, budget_.remaining(bob));
        assertEquals(450L, budget_.getBuffered());

        budget_.release(alice, 450L);
        assertEquals(PER_DEVICE, budget_.remaining(alice));
        assertEquals(0L, budget_.getBuffered());
    }

    @Test
    public void theTotalCapsEveryDeviceTogetherTest() {
        final BufferBudget.Device alice = budget_.device("alice");
        final BufferBudget.Device bob = budget_.device("bob");
        final BufferBudget.Device carol = budget_.device("carol");
        budget_.reserve(alice, 400L);
        budget_.reserve(bob, 400L);
        assertEquals(200L, budget_.remaining(carol), "what is left of the total, under carol's share");
        budget_.reserve(carol, 200L);
        assertEquals(0L, budget_.remaining(carol));
    }

    @Test
    public void shareLargerThanTheTotalIsTheTotalTest() {
        final BufferBudget budget = new BufferBudget(TOTAL, 10L * TOTAL, 3, 1024);
        final BufferBudget.Device alice = budget.device("alice");
        assertEquals(TOTAL, budget.remaining(alice));
    }

    @Test
    public void releasingMoreThanHeldStopsAtZeroTest() {
        final BufferBudget.Device alice = budget_.device("alice");
        final BufferBudget.Device bob = budget_.device("bob");
        budget_.reserve(alice, 100L);
        budget_.reserve(bob, 100L);
        budget_.release(alice, 500L);
        assertEquals(PER_DEVICE, budget_.remaining(alice));
        assertEquals(100L, budget_.getBuffered(), "only what alice held is released, not bob's");
    }

    /**
     * Flows count per device, whatever virtual IP they come from: the stack names a device by its
     * identity, so 4 IKE SAs no longer get 4 times the limit.
     */
    @Test
    public void flowsAreLimitedPerDeviceTest() {
        final BufferBudget.Device alice = budget_.device("alice");
        assertTrue(budget_.openFlow(alice, true));
        assertTrue(budget_.openFlow(budget_.device("alice"), true));
        assertTrue(budget_.openFlow(alice, true));
        assertFalse(budget_.openFlow(alice, true), "at its limit of 3");
        assertFalse(budget_.openFlow(budget_.device("alice"), true), "from any of its addresses");
        assertTrue(budget_.openFlow(budget_.device("bob"), true), "another device is not affected");

        budget_.closeFlow(alice, true);
        assertTrue(budget_.openFlow(alice, true), "a closed flow frees a place");
        assertEquals(3, alice.getFlows());
    }

    /**
     * Every device's TCP flows together are held to a limit too: each upstream TCP socket can hold
     * kernel memory the budget doesn't see. UDP flows, one for each DNS lookup, don't count.
     */
    @Test
    public void tcpFlowsAreLimitedInAllTest() {
        final BufferBudget budget = new BufferBudget(TOTAL, PER_DEVICE, 3, 4);
        final BufferBudget.Device alice = budget.device("alice");
        final BufferBudget.Device bob = budget.device("bob");
        assertTrue(budget.openFlow(alice, true));
        assertTrue(budget.openFlow(alice, true));
        assertTrue(budget.openFlow(bob, true));
        assertTrue(budget.openFlow(bob, true));
        assertFalse(budget.openFlow(budget.device("carol"), true), "every device together is at 4");
        assertEquals(4, budget.getTcpFlows());
        assertTrue(budget.openFlow(alice, false), "UDP doesn't count against it, only the device's limit");
        assertFalse(budget.openFlow(alice, false), "alice is at her 3");
        budget.closeFlow(alice, false);
        assertEquals(4, budget.getTcpFlows());

        budget.closeFlow(alice, true);
        assertTrue(budget.openFlow(budget.device("carol"), true), "a closed flow frees a place for anyone");
        budget.closeFlow(budget.device("dave"), true);
        assertEquals(4, budget.getTcpFlows(), "closing a flow a device doesn't have changes nothing");
    }

    /**
     * Data drained past the budget after a server's close is held to half the budget, in all and
     * per device, and never counts against what the others may buffer.
     */
    @Test
    public void drainedDataHasAnAllowanceOfItsOwnTest() {
        final BufferBudget.Device alice = budget_.device("alice");
        final BufferBudget.Device bob = budget_.device("bob");
        final BufferBudget.Device carol = budget_.device("carol");
        assertTrue(budget_.reserveDrained(alice, PER_DEVICE / 2));
        assertFalse(budget_.reserveDrained(alice, 1L), "half its share");
        assertEquals(PER_DEVICE, budget_.remaining(alice), "not counted against its share");
        assertEquals(PER_DEVICE, budget_.remaining(bob));
        assertTrue(budget_.reserveDrained(bob, PER_DEVICE / 2));
        assertTrue(budget_.reserveDrained(carol, TOTAL / 2 - PER_DEVICE));
        assertFalse(budget_.reserveDrained(budget_.device("dave"), 1L), "half the total");
        assertEquals(TOTAL / 2, budget_.getDrained());
        assertEquals(TOTAL / 2, budget_.getBuffered(), "but counted as held");

        budget_.releaseDrained(alice, PER_DEVICE);
        budget_.releaseDrained(bob, TOTAL);
        budget_.releaseDrained(carol, TOTAL);
        assertEquals(0L, budget_.getDrained());
        assertEquals(1, budget_.getDevices(), "dave, created by the lookup, is all that is left");
    }

    @Test
    public void deviceWithNothingLeftIsForgottenTest() {
        final BufferBudget.Device alice = budget_.device("alice");
        assertTrue(budget_.openFlow(alice, true));
        budget_.reserve(alice, 10L);
        budget_.closeFlow(alice, true);
        assertSame(alice, budget_.device("alice"), "still holding data");
        budget_.release(alice, 10L);

        assertEquals(0, budget_.getDevices());
        // A closed flow's late release (a write that completes after it closed) is harmless.
        budget_.release(alice, 10L);
        budget_.closeFlow(alice, true);
        assertEquals(0, alice.getFlows());
        assertEquals(0L, budget_.getBuffered());
    }

    @Test
    public void waiterOnItsDeviceShareIsWokenByThatDeviceOnlyTest() {
        final BufferBudget.Device alice = budget_.device("alice");
        final BufferBudget.Device bob = budget_.device("bob");
        final Waiter waiter = new Waiter();
        budget_.reserve(alice, PER_DEVICE);
        budget_.reserve(bob, 100L);
        budget_.await(alice, waiter);

        budget_.release(bob, 100L);
        assertEquals(0, waiter.woken(), "bob's releases don't wake alice's flows: her share is still used up");
        budget_.release(alice, 50L);
        assertEquals(0, waiter.woken(), "not on every byte: only once a quarter of the share is free");
        budget_.release(alice, 50L);

        assertEquals(1, waiter.woken());
        budget_.release(alice, 100L);
        assertEquals(1, waiter.woken(), "woken once: it waits again if it needs to");
    }

    @Test
    public void waiterOnTheTotalIsWokenByAnyDeviceTest() {
        final BufferBudget.Device alice = budget_.device("alice");
        final BufferBudget.Device bob = budget_.device("bob");
        final BufferBudget.Device carol = budget_.device("carol");
        final Waiter waiter = new Waiter();
        budget_.reserve(alice, PER_DEVICE);
        budget_.reserve(bob, PER_DEVICE);
        budget_.reserve(carol, 200L);
        budget_.await(carol, waiter);

        budget_.release(alice, 100L);
        assertEquals(0, waiter.woken(), "under a quarter of the total free");
        budget_.release(bob, 150L);
        assertEquals(1, waiter.woken(), "bob's release frees the total carol waited on");
    }

    @Test
    public void wokenWaiterWithStillNoBudgetWaitsAgainOnWhatRanOutTest() {
        final BufferBudget.Device alice = budget_.device("alice");
        final BufferBudget.Device bob = budget_.device("bob");
        final BufferBudget.Device carol = budget_.device("carol");
        final AtomicInteger woken = new AtomicInteger();
        // Like a flow: on waking, check again and wait again if there is still nothing.
        final BufferBudget.Waiter waiter = new BufferBudget.Waiter() {
            @Override
            public void onBudgetAvailable() {
                woken.incrementAndGet();
                if (budget_.remaining(carol) <= 0L) {
                    budget_.await(carol, this);
                }
            }
        };
        budget_.reserve(carol, PER_DEVICE);
        budget_.await(carol, waiter);
        budget_.reserve(alice, PER_DEVICE);
        budget_.reserve(bob, PER_DEVICE);
        // Carol frees a quarter of her share, but alice and bob now hold the rest of the total.
        budget_.reserve(alice, 100L);
        budget_.release(carol, 100L);
        assertEquals(1, woken.get());
        assertTrue(budget_.remaining(carol) <= 0L, "nothing to read with yet: it waits on the total now");

        budget_.release(alice, 500L);
        assertEquals(2, woken.get(), "woken again by the total, which carol's share no longer limits");
        assertEquals(100L, budget_.remaining(carol));
    }

    @Test
    public void forgottenWaiterIsNeverWokenTest() {
        final BufferBudget.Device alice = budget_.device("alice");
        final Waiter waiter = new Waiter();
        assertTrue(budget_.openFlow(alice, true));
        budget_.reserve(alice, PER_DEVICE);
        budget_.await(alice, waiter);
        budget_.forget(alice, waiter);
        budget_.release(alice, PER_DEVICE);
        assertEquals(0, waiter.woken());
        budget_.closeFlow(alice, true);

        assertEquals(0, budget_.getDevices());
    }

}
