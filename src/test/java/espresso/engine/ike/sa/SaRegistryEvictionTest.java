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

import espresso.engine.crypto.Bytes;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Which half-open IKE SA {@link SaRegistry#evictableHalfOpen} gives up for a new one.
 */
public final class SaRegistryEvictionTest {

    private long nextSpi_;

    public SaRegistryEvictionTest() {
        nextSpi_ = 1L;
    }

    @Test
    public void noneYoungerThanTheCutoffIsEvictedTest() {
        final SaRegistry registry = new SaRegistry();
        registry.addHalfOpen(halfOpen("198.51.100.1", 1_000L));
        registry.addHalfOpen(halfOpen("198.51.100.2", 2_000L));

        assertTrue(registry.evictableHalfOpen(999L).isEmpty(), "every one is younger");
        assertEquals("198.51.100.1", peerOf(registry.evictableHalfOpen(1_500L)));
    }

    @Test
    public void theNetworkHoldingTheMostLosesOneFirstTest() {
        final SaRegistry registry = new SaRegistry();
        // A real client, waiting longest, then three from one other network.
        registry.addHalfOpen(halfOpen("192.0.2.10", 100L));
        registry.addHalfOpen(halfOpen("198.51.100.1", 200L));
        registry.addHalfOpen(halfOpen("198.51.100.2", 300L));
        registry.addHalfOpen(halfOpen("198.51.100.3", 400L));

        assertEquals("198.51.100.1", peerOf(registry.evictableHalfOpen(1_000L)),
                "the longest waiting of the busiest network, not the real client");
    }

    @Test
    public void onATieTheLongestWaitingIsEvictedTest() {
        final SaRegistry registry = new SaRegistry();
        registry.addHalfOpen(halfOpen("198.51.100.1", 100L));
        registry.addHalfOpen(halfOpen("203.0.113.1", 200L));

        assertEquals("198.51.100.1", peerOf(registry.evictableHalfOpen(1_000L)));
    }

    @Test
    public void onlyOldEnoughOnesOfTheBusiestNetworkCountTest() {
        final SaRegistry registry = new SaRegistry();
        registry.addHalfOpen(halfOpen("192.0.2.10", 100L));
        // The busiest network's SAs are all too young: the old enough one goes.
        registry.addHalfOpen(halfOpen("198.51.100.1", 5_000L));
        registry.addHalfOpen(halfOpen("198.51.100.2", 5_000L));

        assertEquals("192.0.2.10", peerOf(registry.evictableHalfOpen(1_000L)));
    }

    private IkeSa halfOpen(
            final String address,
            final long createdAt) {
        final InetSocketAddress peer = new InetSocketAddress(address, 500);
        final long spi = nextSpi_++;

        return new IkeSa(spi, spi, null, null, Bytes.random(32), Bytes.random(32), Bytes.random(300),
                Bytes.random(400), peer, false, IkeSa.State.INIT_DONE, createdAt);
    }

    private static String peerOf(
            final Optional<IkeSa> sa) {
        final IkeSa evicted = sa.orElseThrow();
        final InetSocketAddress peer = evicted.getInitPeer();

        return peer.getHostString();
    }

}
