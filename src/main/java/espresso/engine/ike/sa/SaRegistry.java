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
import com.google.common.collect.Maps;
import espresso.engine.crypto.Bytes;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * Every live IKE and Child SA, indexed the ways the packet paths look them up. Confined to the
 * event loop.
 */
public final class SaRegistry {

    /**
     * SPIs 1-255 are reserved by IANA (RFC 4303 2.1).
     */
    private static final int MIN_ESP_SPI = 256;

    /**
     * A half-open IKE SA younger than this is never evicted: a real client sends IKE_AUTH within a
     * round trip or two of its IKE_SA_INIT, far sooner. Evicting the longest waiting whatever its
     * age, enough networks answering COOKIEs turned the table over faster than that, and every
     * client's IKE_AUTH found its SA gone.
     */
    public static final long MIN_EVICTION_AGE_MILLIS = 2_000L;

    // In the order they arrived, so the oldest can be evicted when every slot is taken.
    private final Map<HalfOpenKey, IkeSa> halfOpen_;
    private final Map<Long, IkeSa> byResponderSpi_;
    private final Map<Integer, ChildSa> childByInboundSpi_;
    private final Map<Integer, IkeSa> byVirtualIp_;

    public SaRegistry() {
        halfOpen_ = Maps.newLinkedHashMap();
        byResponderSpi_ = Maps.newHashMap();
        childByInboundSpi_ = Maps.newHashMap();
        byVirtualIp_ = Maps.newHashMap();
    }

    /**
     * A half-open SA is found by the initiator's SPI and address, since its first request
     * carries no responder SPI (RFC 7296 2.1).
     */
    private record HalfOpenKey(
            long initiatorSpi,
            InetSocketAddress peer) {

        private HalfOpenKey {
            checkNotNull(peer, "Peer cannot be null.");
        }

    }

    public Optional<IkeSa> findHalfOpen(
            final long initiatorSpi,
            final InetSocketAddress peer) {
        return Optional.ofNullable(halfOpen_.get(new HalfOpenKey(initiatorSpi, peer)));
    }

    public int halfOpenCount() {
        return halfOpen_.size();
    }

    /**
     * Half-open SAs from {@code address}'s network ({@link SourcePrefix}: any address in its /24 or
     * /64, any port) that did, or did not, answer a COOKIE.
     */
    public int halfOpenCount(
            final InetAddress address,
            final boolean cookieVerified) {
        final InetAddress network = SourcePrefix.of(address);
        return (int) halfOpen_.values().stream()
                .filter(sa -> sa.isCookieVerified() == cookieVerified)
                .filter(sa -> network.equals(networkOf(sa)))
                .count();
    }

    /**
     * The half-open IKE SA to evict for a new one, if any may be: of those created at or before
     * {@code createdBy}, the one waiting longest from the network holding the most half-open SAs.
     * A younger one is never chosen, so a client between IKE_SA_INIT and IKE_AUTH keeps its slot
     * however fast others arrive; and a network holding many slots loses one before a network
     * holding one, so a real client isn't the one evicted when a few networks hold the rest.
     */
    public Optional<IkeSa> evictableHalfOpen(
            final long createdBy) {
        final Map<InetAddress, Integer> perNetwork = Maps.newHashMap();
        for (final IkeSa sa : halfOpen_.values()) {
            perNetwork.merge(networkOf(sa), 1, Integer::sum);
        }

        // Oldest first: on a tie, the one that has waited longest.
        IkeSa chosen = null;
        int chosenCount = 0;
        for (final IkeSa sa : halfOpen_.values()) {
            if (sa.getCreatedAt() > createdBy) {
                continue;
            }

            final int count = perNetwork.get(networkOf(sa));
            if (count > chosenCount) {
                chosen = sa;
                chosenCount = count;
            }
        }

        return Optional.ofNullable(chosen);
    }

    public Optional<IkeSa> findByResponderSpi(
            final long responderSpi) {
        return Optional.ofNullable(byResponderSpi_.get(responderSpi));
    }

    public Optional<ChildSa> findChild(
            final int inboundSpi) {
        return Optional.ofNullable(childByInboundSpi_.get(inboundSpi));
    }

    public Optional<IkeSa> findByVirtualIp(
            final int virtualIp) {
        return Optional.ofNullable(byVirtualIp_.get(virtualIp));
    }

    public List<IkeSa> findEstablished(
            final String identity) {
        return byResponderSpi_.values().stream()
                .filter(sa -> sa.getState() == IkeSa.State.ESTABLISHED && identity.equals(sa.getIdentity()))
                .collect(ImmutableList.toImmutableList());
    }

    /**
     * Every IKE SA of an authenticated client, established or just replaced by a rekey, oldest
     * first.
     */
    public List<IkeSa> findActive(
            final String identity) {
        return byResponderSpi_.values().stream()
                .filter(sa -> identity.equals(sa.getIdentity()))
                .filter(sa -> sa.getState() == IkeSa.State.ESTABLISHED || sa.getState() == IkeSa.State.REKEYED)
                .sorted(java.util.Comparator.comparingLong(IkeSa::getCreatedAt))
                .collect(ImmutableList.toImmutableList());
    }

    public List<IkeSa> all() {
        return ImmutableList.copyOf(byResponderSpi_.values());
    }

    public void addHalfOpen(
            final IkeSa sa) {
        halfOpen_.put(new HalfOpenKey(sa.getInitiatorSpi(), sa.getInitPeer()), sa);
        byResponderSpi_.put(sa.getResponderSpi(), sa);
    }

    /**
     * Moves a half-open SA to established after IKE_AUTH; it is then found only by SPI.
     */
    public void promote(
            final IkeSa sa) {
        halfOpen_.remove(new HalfOpenKey(sa.getInitiatorSpi(), sa.getInitPeer()));
    }

    /**
     * Adds an IKE SA created by a rekey, which is never half-open.
     */
    public void addEstablished(
            final IkeSa sa) {
        byResponderSpi_.put(sa.getResponderSpi(), sa);
    }

    public void addChild(
            final ChildSa child) {
        childByInboundSpi_.put(child.getInboundSpi(), child);
    }

    public void removeChild(
            final ChildSa child) {
        childByInboundSpi_.remove(child.getInboundSpi());
    }

    public void bindVirtualIp(
            final int virtualIp,
            final IkeSa sa) {
        byVirtualIp_.put(virtualIp, sa);
    }

    /**
     * Removes an IKE SA and every Child SA it still owns.
     *
     * <p>Returns true if {@code sa} held its virtual IP, which the caller should release; false if
     * the address has moved on (an IKE rekey) or there is none.
     */
    public boolean remove(
            final IkeSa sa) {
        halfOpen_.remove(new HalfOpenKey(sa.getInitiatorSpi(), sa.getInitPeer()));
        byResponderSpi_.remove(sa.getResponderSpi(), sa);
        for (final ChildSa child : sa.getChildren()) {
            if (child.getOwner() == sa) {
                childByInboundSpi_.remove(child.getInboundSpi());
            }
        }

        sa.getChildren().clear();
        final int virtualIp = sa.getVirtualIp();
        if (virtualIp != 0 && byVirtualIp_.get(virtualIp) == sa) {
            byVirtualIp_.remove(virtualIp);
            return true;
        }

        return false;
    }

    public long newResponderSpi() {
        long spi = Bytes.randomLong();
        while (spi == 0L || byResponderSpi_.containsKey(spi)) {
            spi = Bytes.randomLong();
        }

        return spi;
    }

    public int newInboundSpi() {
        int spi = Bytes.randomInt();
        while (Integer.compareUnsigned(spi, MIN_ESP_SPI) < 0 || childByInboundSpi_.containsKey(spi)) {
            spi = Bytes.randomInt();
        }

        return spi;
    }

    private static InetAddress networkOf(
            final IkeSa sa) {
        final InetSocketAddress peer = sa.getInitPeer();
        return SourcePrefix.of(peer.getAddress());
    }

}
