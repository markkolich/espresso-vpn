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

import com.google.common.hash.Hashing;

import java.security.MessageDigest;

/**
 * An {@link IkeSa}'s last response, to send again when the client retransmits the request it answers
 * (RFC 7296 2.1). Confined to the event loop.
 */
final class LastResponse {

    /**
     * The most times one request's retransmission is answered.
     */
    /* package */ static final int MAX_ANSWERED = 10;

    private long messageId_;
    private byte[] response_;
    // SHA-256 of the request response_ answers: only an exact copy of it gets that response again,
    // and only MAX_ANSWERED times.
    private byte[] requestDigest_;
    private int answered_;

    /* package */ LastResponse() {
        messageId_ = -1L;
    }

    /* package */ byte[] getResponse() {
        return response_;
    }

    /**
     * Keeps the response to {@code request}, which has {@code messageId}, in place of the last one.
     */
    /* package */ void record(
            final long messageId,
            final byte[] request,
            final byte[] response) {
        messageId_ = messageId;
        requestDigest_ = digest(request);
        response_ = response;
        answered_ = 0;
    }

    /**
     * Counts one more retransmission of the last request as answered, if it may be: at most
     * {@link #MAX_ANSWERED} per request. A client gives up long before that (iOS and strongSwan
     * retransmit about five times); past it, a copy is most likely replayed from a forged address,
     * and answering it without end would reflect the response at that address.
     */
    /* package */ boolean answer() {
        if (answered_ >= MAX_ANSWERED) {
            return false;
        }

        answered_++;
        return true;
    }

    /**
     * Whether the response kept answers {@code request}: the same message ID and bitwise identical,
     * as RFC 7296 2.1 requires a retransmission to be. Anything else with that message ID, however
     * it authenticates, gets nothing, so the response can't be solicited with a small message from a
     * forged address.
     */
    /* package */ boolean answers(
            final long messageId,
            final byte[] request) {
        return response_ != null && messageId == messageId_
                && MessageDigest.isEqual(requestDigest_, digest(request));
    }

    private static byte[] digest(
            final byte[] request) {
        return Hashing.sha256().hashBytes(request).asBytes();
    }

}
