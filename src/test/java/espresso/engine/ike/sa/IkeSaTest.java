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
import espresso.engine.crypto.Bytes;
import espresso.engine.ike.payload.TsPayload;
import espresso.engine.loop.Scheduler.Cancellable;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class IkeSaTest {

    private static final InetSocketAddress PEER = new InetSocketAddress("192.0.2.1", 4500);
    private static final InetSocketAddress CELLULAR = new InetSocketAddress("198.51.100.1", 10_000);

    @Test
    public void onlyAnExactCopyOfTheAnsweredRequestIsARetransmissionTest() {
        final IkeSa sa = newSa();
        final byte[] request = Bytes.random(80);
        assertFalse(sa.isRetransmission(-1L, request), "nothing answered yet");

        sa.recordResponse(3L, request, Bytes.random(400));
        assertTrue(sa.isRetransmission(3L, request.clone()));
        assertEquals(4L, sa.getExpectedMessageId());

        final byte[] altered = request.clone();
        altered[altered.length - 1] ^= 1;
        assertFalse(sa.isRetransmission(3L, altered), "same message ID, different bytes");
        assertFalse(sa.isRetransmission(3L, Bytes.random(60)), "same message ID, a smaller message");
        assertFalse(sa.isRetransmission(2L, request), "a different message ID");
    }

    @Test
    public void retransmissionIsAnsweredAtMostTenTimesPerRequestTest() {
        final IkeSa sa = newSa();
        sa.recordResponse(1L, Bytes.random(80), Bytes.random(400));
        for (int i = 0; i < IkeSa.MAX_RETRANSMISSIONS_ANSWERED; i++) {
            assertTrue(sa.answerRetransmission(), "retransmission " + (i + 1));
        }

        assertFalse(sa.answerRetransmission());
        assertFalse(sa.answerRetransmission());

        // The next request gets its own allowance.
        sa.recordResponse(2L, Bytes.random(80), Bytes.random(400));
        assertTrue(sa.answerRetransmission());
    }

    @Test
    public void cancelTimersCancelsEveryTimerHoldingTheSaTest() {
        final IkeSa sa = newSa();
        final AtomicInteger cancelled = new AtomicInteger();
        final Cancellable timer = cancelled::incrementAndGet;
        sa.setHalfOpenTimer(timer);
        sa.setIdleTimer(timer);
        sa.setLingerTimer(timer);
        // A Child SA retired by a rekey, lingering for a minute.
        final ChildSa retired = new ChildSa(sa, 1_000, 2_000, null, null, null, null,
                new TsPayload(ImmutableList.of()), 0L);
        retired.setLingerTimer(timer);
        sa.getChildren().add(retired);

        sa.cancelTimers();
        assertEquals(4, cancelled.get());
        sa.cancelTimers();
        assertEquals(4, cancelled.get(), "each is cancelled once");
    }

    @Test
    public void forgetInitMessagesDropsThemTest() {
        final IkeSa sa = newSa();
        sa.forgetInitMessages();
        assertNull(sa.getInitRequest());
        assertNull(sa.getInitResponse());
    }

    @Test
    public void espFromTheNetworkJustLeftDoesNotMoveTheClientBackTest() {
        final IkeSa sa = movedToCellular();
        sa.followEsp(PEER, 1_100L);
        assertEquals(CELLULAR, sa.getPeer());
        assertEquals(1_100L, sa.getLastSeen(), "it was heard from all the same");
        sa.followEsp(new InetSocketAddress(PEER.getAddress(), 4501), 1_200L);
        assertEquals(CELLULAR, sa.getPeer(), "nor from another port there");
    }

    @Test
    public void newPortsWhereTheClientIsAreFollowedTest() {
        final IkeSa sa = movedToCellular();
        final InetSocketAddress rebound = new InetSocketAddress(CELLULAR.getAddress(), 10_001);
        sa.followEsp(rebound, 1_100L);
        assertEquals(rebound, sa.getPeer());
    }

    @Test
    public void portChangesAreFollowedAfterAMoveWithinOneNetworkTest() {
        final IkeSa sa = newSa();
        final InetSocketAddress second = new InetSocketAddress(PEER.getAddress(), 4501);
        final InetSocketAddress third = new InetSocketAddress(PEER.getAddress(), 4502);
        sa.updatePeer(second, true, 1_000L);
        sa.moved(PEER, 1_000L);
        sa.followEsp(PEER, 1_100L);
        assertEquals(second, sa.getPeer(), "the port just left");
        sa.followEsp(third, 1_200L);
        assertEquals(third, sa.getPeer());
    }

    @Test
    public void clientsStillSendingFromTheNetworkTheyLeftAreFollowedInTheEndTest() {
        final IkeSa sa = movedToCellular();
        sa.followEsp(PEER, 1_000L + PeerAddress.LEFT_ADDRESS_GRACE_MILLIS - 1L);
        assertEquals(CELLULAR, sa.getPeer());
        sa.followEsp(PEER, 1_000L + PeerAddress.LEFT_ADDRESS_GRACE_MILLIS);
        assertEquals(PEER, sa.getPeer());
    }

    @Test
    public void movingBackWithMobikeIsFollowedAtOnceTest() {
        final IkeSa sa = movedToCellular();
        sa.updatePeer(PEER, true, 1_500L);
        sa.moved(CELLULAR, 1_500L);
        sa.followEsp(PEER, 1_600L);
        assertEquals(PEER, sa.getPeer());
        sa.followEsp(CELLULAR, 1_700L);
        assertEquals(PEER, sa.getPeer(), "now cellular is the one just left");
    }

    /**
     * An SA whose client moved from {@link #PEER} to {@link #CELLULAR}, with MOBIKE, at 1,000 ms.
     */
    private static IkeSa movedToCellular() {
        final IkeSa sa = newSa();
        sa.updatePeer(CELLULAR, true, 1_000L);
        sa.moved(PEER, 1_000L);

        return sa;
    }

    private static IkeSa newSa() {
        return new IkeSa(1L, 2L, null, null, Bytes.random(32), Bytes.random(32), Bytes.random(300),
                Bytes.random(400), PEER, true, IkeSa.State.INIT_DONE, 0L);
    }

}
