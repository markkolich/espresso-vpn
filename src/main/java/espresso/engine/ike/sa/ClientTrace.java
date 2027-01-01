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

import espresso.engine.ike.ExchangeType;
import espresso.util.Logs;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetSocketAddress;

/**
 * What an IKE SA's client was last up to, for the log: its latest request, how often it repeated
 * that after the answer was sent, and how many it sent out of turn. A client that kept repeating
 * one before it started over wasn't getting the answers; one that didn't had its own reasons, or
 * its requests no longer got here. All at DEBUG: this class has its own logger in logback.xml.
 * Nothing acts on any of it. Confined to the event loop.
 */
final class ClientTrace {

    private static final Logger LOG = LoggerFactory.getLogger(ClientTrace.class);

    /**
     * How often, at most, one SA's unannounced moves are logged: a client sending from two
     * networks at once moves with every other packet.
     */
    private static final long FOLLOWED_LOG_INTERVAL_MILLIS = 10_000L;

    // Null until the first request is answered, as it is on an SA a rekey just made.
    private ExchangeType request_;
    private long requestAt_;
    private int repeats_;
    private long repeatedAt_;
    private int outOfTurn_;

    private boolean followedLogged_;
    private long followedLoggedAt_;

    /* package */ void answered(
            final ExchangeType request,
            final long now) {
        request_ = request;
        requestAt_ = now;
        repeats_ = 0;
        outOfTurn_ = 0;
    }

    /**
     * The latest request came again, an exact copy. Not proof the client is there: anyone who saw
     * it can send it.
     */
    /* package */ void repeated(
            final long now) {
        repeats_++;
        repeatedAt_ = now;
    }

    /**
     * A message with a message ID other than the next one was dropped, unauthenticated.
     */
    /* package */ void outOfTurn() {
        outOfTurn_++;
    }

    /**
     * The client's ESP moved the tunnel to another address, with no MOBIKE update.
     */
    /* package */ void followed(
            final String identity,
            final InetSocketAddress from,
            final InetSocketAddress to,
            final long now) {
        final boolean justLogged = followedLogged_ && now - followedLoggedAt_ < FOLLOWED_LOG_INTERVAL_MILLIS;
        if (justLogged || !LOG.isDebugEnabled()) {
            return;
        }

        followedLogged_ = true;
        followedLoggedAt_ = now;
        LOG.debug("{} followed from {} to {} (its packets, no MOBIKE update)", Logs.safe(identity), from, to);
    }

    /**
     * The client started over, with INITIAL_CONTACT, and this SA is about to be closed.
     */
    /* package */ void startedOver(
            final IkeSa sa,
            final long now) {
        if (!LOG.isDebugEnabled()) {
            return;
        }

        if (request_ == null) {
            LOG.debug("{} had no requests", sa);
            return;
        }

        final String repeated = repeats_ == 0 ? "not repeated"
                : "repeated " + repeats_ + "x until " + seconds(now, repeatedAt_) + " ago";
        LOG.debug("{} last request {} {} ago, {}, {} out of turn since", sa, request_, seconds(now, requestAt_),
                repeated, outOfTurn_);
    }

    private static String seconds(
            final long now,
            final long then) {
        return (now - then) / 1000L + "s";
    }

}
