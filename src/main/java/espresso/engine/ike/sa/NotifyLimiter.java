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

import com.google.common.collect.Maps;

import java.net.InetSocketAddress;
import java.util.Map;

/**
 * Limits the unprotected notifications Espresso sends to strangers, which anyone can solicit
 * with a spoofed source: at most one per peer per {@code perPeerMillis}, and at most
 * {@code perSecond} in all.
 *
 * <p>Confined to the event loop.
 */
public final class NotifyLimiter {

    private static final long SECOND_MILLIS = 1_000L;

    /**
     * Peers remembered; past it the memory starts over, so a flood of sources cannot grow it.
     */
    private static final int MAX_PEERS = 1_024;

    private final long perPeerMillis_;
    private final int perSecond_;
    private final Map<InetSocketAddress, Long> lastSent_;
    private long windowStart_;
    private int sentInWindow_;

    public NotifyLimiter(
            final long perPeerMillis,
            final int perSecond) {
        lastSent_ = Maps.newHashMap();
        windowStart_ = Long.MIN_VALUE;

        perPeerMillis_ = perPeerMillis;
        perSecond_ = perSecond;
    }

    /**
     * Whether a notification may go to {@code peer} now; if so, it is counted as sent.
     */
    public boolean tryAcquire(
            final InetSocketAddress peer,
            final long now) {
        final Long last = lastSent_.get(peer);
        if (last != null && now - last < perPeerMillis_) {
            return false;
        }

        if (windowStart_ == Long.MIN_VALUE || now - windowStart_ >= SECOND_MILLIS) {
            windowStart_ = now;
            sentInWindow_ = 0;
        }

        if (sentInWindow_ >= perSecond_) {
            return false;
        }

        sentInWindow_++;
        if (lastSent_.size() >= MAX_PEERS) {
            lastSent_.clear();
        }

        lastSent_.put(peer, now);
        return true;
    }

}
