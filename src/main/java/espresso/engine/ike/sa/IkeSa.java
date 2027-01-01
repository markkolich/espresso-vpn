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

import com.google.common.collect.Lists;
import espresso.engine.loop.Scheduler.Cancellable;

import java.net.InetSocketAddress;
import java.util.List;
import java.util.Optional;

/**
 * One IKE SA, from IKE_SA_INIT until it is deleted or replaced by a rekey. Espresso is always
 * the responder: the client is the original initiator. Confined to the event loop.
 */
public final class IkeSa {

    /**
     * The most times one request's retransmission is answered with the cached response.
     */
    public static final int MAX_RETRANSMISSIONS_ANSWERED = LastResponse.MAX_ANSWERED;

    public enum State {
        /**
         * IKE_SA_INIT answered; waiting for IKE_AUTH ("half-open").
         */
        INIT_DONE,
        ESTABLISHED,
        /**
         * Replaced by a CREATE_CHILD_SA IKE rekey; kept until the client deletes it.
         */
        REKEYED,
        DELETED
    }

    private final long initiatorSpi_;
    private final long responderSpi_;
    private final IkeSuite suite_;
    private IkeKeys keys_;
    private final long createdAt_;

    // IKE_SA_INIT material that IKE_AUTH needs. The messages, up to a datagram each, are dropped
    // once IKE_AUTH succeeds (see forgetInitMessages).
    private final byte[] nonceI_;
    private final byte[] nonceR_;
    private byte[] initRequest_;
    private byte[] initResponse_;

    private final List<ChildSa> children_;

    /**
     * Where IKE_SA_INIT came from, which keys the half-open lookup even after the peer moves.
     */
    private final InetSocketAddress initPeer_;

    private State state_;
    private final PeerAddress peer_;
    private long lastSeen_;
    private final ClientTrace trace_;

    private long expectedMessageId_;
    private final LastResponse lastResponse_;

    private String identity_;
    private int virtualIp_;
    private boolean mobike_;
    // Both sides sent USE_PPK in IKE_SA_INIT (RFC 8784), and IKE_AUTH mixed a PPK in.
    private boolean ppkOffered_;
    private boolean ppk_;
    private boolean cookieVerified_;
    private Cancellable halfOpenTimer_;
    // The idle check and the post-rekey linger: each holds this SA until it runs, so both are
    // cancelled when it is deleted.
    private Cancellable idleTimer_;
    private Cancellable lingerTimer_;

    public IkeSa(
            final long initiatorSpi,
            final long responderSpi,
            final IkeSuite suite,
            final IkeKeys keys,
            final byte[] nonceI,
            final byte[] nonceR,
            final byte[] initRequest,
            final byte[] initResponse,
            final InetSocketAddress peer,
            final boolean natTraversal,
            final State state,
            final long now) {
        children_ = Lists.newArrayList();
        trace_ = new ClientTrace();
        lastResponse_ = new LastResponse();

        initiatorSpi_ = initiatorSpi;
        responderSpi_ = responderSpi;
        suite_ = suite;
        keys_ = keys;
        nonceI_ = nonceI;
        nonceR_ = nonceR;
        initRequest_ = initRequest;
        initResponse_ = initResponse;
        peer_ = new PeerAddress(peer, natTraversal);
        initPeer_ = peer;
        state_ = state;
        createdAt_ = now;
        lastSeen_ = now;
    }

    public long getInitiatorSpi() {
        return initiatorSpi_;
    }

    public long getResponderSpi() {
        return responderSpi_;
    }

    public IkeSuite getSuite() {
        return suite_;
    }

    /**
     * Replaces the keys after IKE_AUTH mixed a post-quantum preshared key into them.
     */
    public void setKeys(
            final IkeKeys keys) {
        keys_ = keys;
    }

    public IkeKeys getKeys() {
        return keys_;
    }

    public long getCreatedAt() {
        return createdAt_;
    }

    public byte[] getNonceI() {
        return nonceI_;
    }

    public byte[] getNonceR() {
        return nonceR_;
    }

    public byte[] getInitRequest() {
        return initRequest_;
    }

    public byte[] getInitResponse() {
        return initResponse_;
    }

    /**
     * Drops the IKE_SA_INIT messages once IKE_AUTH no longer needs them, so an established SA
     * doesn't hold up to two datagrams it will never use again.
     */
    public void forgetInitMessages() {
        initRequest_ = null;
        initResponse_ = null;
    }

    public List<ChildSa> getChildren() {
        return children_;
    }

    /**
     * The Child SA used to send to the client: the newest one not retired by a rekey.
     */
    public Optional<ChildSa> currentChild() {
        for (int i = children_.size() - 1; i >= 0; i--) {
            if (!children_.get(i).isRetired()) {
                return Optional.of(children_.get(i));
            }
        }

        return Optional.empty();
    }

    public State getState() {
        return state_;
    }

    public void setState(
            final State state) {
        state_ = state;
    }

    public InetSocketAddress getPeer() {
        return peer_.getAddress();
    }

    public InetSocketAddress getInitPeer() {
        return initPeer_;
    }

    /**
     * Whether the IKE_SA_INIT that created this SA answered a COOKIE challenge, which proves the
     * client can receive at its source address.
     */
    public boolean isCookieVerified() {
        return cookieVerified_;
    }

    public void setCookieVerified(
            final boolean cookieVerified) {
        cookieVerified_ = cookieVerified;
    }

    public boolean isNatTraversal() {
        return peer_.isNatTraversal();
    }

    /**
     * Records where the client is now. Called only for authenticated packets, so NAT rebinding
     * and MOBIKE address changes follow the client without letting anyone redirect its traffic.
     */
    public void updatePeer(
            final InetSocketAddress peer,
            final boolean natTraversal,
            final long now) {
        peer_.update(peer, natTraversal);
        lastSeen_ = now;
    }

    /**
     * Records that the client said (MOBIKE) it moved here from {@code previousPeer}.
     */
    /* package */ void moved(
            final InetSocketAddress previousPeer,
            final long now) {
        peer_.left(previousPeer, now);
    }

    /**
     * Follows the client to where its newest authentic ESP packet came from, so a NAT that gives
     * it a new port doesn't cut it off, unless that is the address it just left: a phone switching
     * networks can still send there after its MOBIKE update, and following that packet would send
     * its traffic to the network it is leaving.
     */
    public void followEsp(
            final InetSocketAddress source,
            final long now) {
        if (peer_.isJustLeft(source, now)) {
            touch(now);
            return;
        }

        final InetSocketAddress current = peer_.getAddress();
        if (!source.getAddress().equals(current.getAddress())) {
            trace_.followed(identity_, current, source, now);
        }

        updatePeer(source, true, now);
    }

    public void touch(
            final long now) {
        lastSeen_ = now;
    }

    /* package */ ClientTrace getTrace() {
        return trace_;
    }

    public long getLastSeen() {
        return lastSeen_;
    }

    public long getExpectedMessageId() {
        return expectedMessageId_;
    }

    public void setExpectedMessageId(
            final long expectedMessageId) {
        expectedMessageId_ = expectedMessageId;
    }

    public byte[] getLastResponse() {
        return lastResponse_.getResponse();
    }

    /**
     * Caches the response to {@code request}, which has {@code messageId}, to send again if the
     * client retransmits that request (RFC 7296 2.1), and expects the next request.
     */
    public void recordResponse(
            final long messageId,
            final byte[] request,
            final byte[] response) {
        lastResponse_.record(messageId, request, response);
        expectedMessageId_ = messageId + 1;
    }

    /**
     * Counts one more retransmission of the last request as answered, if it may be: at most
     * {@link #MAX_RETRANSMISSIONS_ANSWERED} per request ({@link LastResponse#answer}).
     */
    public boolean answerRetransmission() {
        return lastResponse_.answer();
    }

    /**
     * Whether {@code request} is a retransmission of the request the cached response answers
     * ({@link LastResponse#answers}).
     */
    public boolean isRetransmission(
            final long messageId,
            final byte[] request) {
        return lastResponse_.answers(messageId, request);
    }

    public String getIdentity() {
        return identity_;
    }

    public void setIdentity(
            final String identity) {
        identity_ = identity;
    }

    public int getVirtualIp() {
        return virtualIp_;
    }

    public void setVirtualIp(
            final int virtualIp) {
        virtualIp_ = virtualIp;
    }

    public boolean isMobike() {
        return mobike_;
    }

    /**
     * Whether the client offered a post-quantum preshared key (USE_PPK) and Espresso agreed.
     */
    public boolean isPpkOffered() {
        return ppkOffered_;
    }

    public void setPpkOffered(
            final boolean ppkOffered) {
        ppkOffered_ = ppkOffered;
    }

    /**
     * Whether this SA's keys have a post-quantum preshared key mixed in (or descend from ones
     * that did, after a rekey).
     */
    public boolean isPpk() {
        return ppk_;
    }

    public void setPpk(
            final boolean ppk) {
        ppk_ = ppk;
    }

    public void setMobike(
            final boolean mobike) {
        mobike_ = mobike;
    }

    public void setHalfOpenTimer(
            final Cancellable halfOpenTimer) {
        halfOpenTimer_ = halfOpenTimer;
    }

    public void cancelHalfOpenTimer() {
        if (halfOpenTimer_ != null) {
            halfOpenTimer_.cancel();
            halfOpenTimer_ = null;
        }
    }

    /**
     * The pending idle check, replacing (not cancelling) the one that scheduled it.
     */
    public void setIdleTimer(
            final Cancellable idleTimer) {
        idleTimer_ = idleTimer;
    }

    public void setLingerTimer(
            final Cancellable lingerTimer) {
        lingerTimer_ = lingerTimer;
    }

    /**
     * Cancels every timer still holding this SA, once it is deleted.
     */
    public void cancelTimers() {
        cancelHalfOpenTimer();
        if (idleTimer_ != null) {
            idleTimer_.cancel();
            idleTimer_ = null;
        }

        if (lingerTimer_ != null) {
            lingerTimer_.cancel();
            lingerTimer_ = null;
        }

        children_.forEach(ChildSa::cancelLingerTimer);
    }

    @Override
    public String toString() {
        return String.format("IKE_SA[%016x:%016x %s %s]", initiatorSpi_, responderSpi_,
                identity_ != null ? identity_ : "-", peer_.getAddress());
    }

}
