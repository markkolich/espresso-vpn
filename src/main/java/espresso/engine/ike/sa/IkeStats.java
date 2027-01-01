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

import java.util.concurrent.atomic.LongAdder;

/**
 * The {@link IkeResponder}'s counters, read by the status API from any thread.
 */
public final class IkeStats {

    private final LongAdder established_;
    private final LongAdder authFailures_;
    private final LongAdder dropped_;
    private final LongAdder rekeys_;
    private final LongAdder rekeysRefused_;
    private final LongAdder cookiesSent_;
    private final LongAdder unknownSpiNotifies_;
    private final LongAdder halfOpenEvicted_;
    private final LongAdder halfOpenRefused_;
    private final LongAdder keyExchangeCeilingRefused_;

    public IkeStats() {
        established_ = new LongAdder();
        authFailures_ = new LongAdder();
        dropped_ = new LongAdder();
        rekeys_ = new LongAdder();
        rekeysRefused_ = new LongAdder();
        cookiesSent_ = new LongAdder();
        unknownSpiNotifies_ = new LongAdder();
        halfOpenEvicted_ = new LongAdder();
        halfOpenRefused_ = new LongAdder();
        keyExchangeCeilingRefused_ = new LongAdder();
    }

    public long getEstablished() {
        return established_.sum();
    }

    public long getAuthFailures() {
        return authFailures_.sum();
    }

    public long getDropped() {
        return dropped_.sum();
    }

    public long getRekeys() {
        return rekeys_.sum();
    }

    /**
     * CREATE_CHILD_SA requests refused because their device was rekeying too often.
     */
    public long getRekeysRefused() {
        return rekeysRefused_.sum();
    }

    public long getCookiesSent() {
        return cookiesSent_.sum();
    }

    /**
     * Half-open IKE SAs evicted to make room for a new one when every slot was taken.
     */
    public long getHalfOpenEvicted() {
        return halfOpenEvicted_.sum();
    }

    /**
     * IKE_SA_INIT requests refused because every half-open slot was taken by IKE SAs too young
     * to evict.
     */
    public long getHalfOpenRefused() {
        return halfOpenRefused_.sum();
    }

    /**
     * IKE_SA_INIT requests refused because every key exchange allowed in a second, COOKIE or
     * not, was already spent: what a flood that answers COOKIEs from many networks looks like.
     */
    public long getKeyExchangeCeilingRefused() {
        return keyExchangeCeilingRefused_.sum();
    }

    /**
     * INVALID_IKE_SPI and INVALID_SPI notifications sent for SAs Espresso doesn't know, e.g.
     * to clients still connected to it from before a restart.
     */
    public long getUnknownSpiNotifies() {
        return unknownSpiNotifies_.sum();
    }

    /* package */ void countEstablished() {
        established_.increment();
    }

    /* package */ void countAuthFailure() {
        authFailures_.increment();
    }

    /* package */ void countDropped() {
        dropped_.increment();
    }

    /* package */ void countRekey() {
        rekeys_.increment();
    }

    /* package */ void countRekeyRefused() {
        rekeysRefused_.increment();
    }

    /* package */ void countCookieSent() {
        cookiesSent_.increment();
    }

    /* package */ void countUnknownSpiNotify() {
        unknownSpiNotifies_.increment();
    }

    /* package */ void countHalfOpenEvicted() {
        halfOpenEvicted_.increment();
    }

    /* package */ void countHalfOpenRefused() {
        halfOpenRefused_.increment();
    }

    /* package */ void countKeyExchangeCeilingRefused() {
        keyExchangeCeilingRefused_.increment();
    }

}
