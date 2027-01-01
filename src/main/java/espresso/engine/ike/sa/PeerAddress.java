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

import java.net.InetAddress;
import java.net.InetSocketAddress;

/**
 * Where an {@link IkeSa}'s client is now, and the address it last left with MOBIKE. Confined to the
 * event loop.
 */
final class PeerAddress {

    /**
     * How long after a MOBIKE move ESP from the address the client left can't move it back. Long
     * enough for packets sent there before the client switched to arrive; past it, a client still
     * sending from there is taken at its word.
     */
    /* package */ static final long LEFT_ADDRESS_GRACE_MILLIS = 5_000L;

    private InetSocketAddress address_;
    private boolean natTraversal_;
    // Where the client's last MOBIKE move was from, and when: null until it moves.
    private InetSocketAddress leftAddress_;
    private long leftAt_;

    /* package */ PeerAddress(
            final InetSocketAddress address,
            final boolean natTraversal) {
        address_ = address;
        natTraversal_ = natTraversal;
    }

    /* package */ InetSocketAddress getAddress() {
        return address_;
    }

    /* package */ boolean isNatTraversal() {
        return natTraversal_;
    }

    /* package */ void update(
            final InetSocketAddress address,
            final boolean natTraversal) {
        address_ = address;
        natTraversal_ = natTraversal;
    }

    /**
     * Records that the client said (MOBIKE) it moved here from {@code previous}.
     */
    /* package */ void left(
            final InetSocketAddress previous,
            final long now) {
        leftAddress_ = previous;
        leftAt_ = now;
    }

    /**
     * Whether the client moved away from {@code source} moments ago: from that very address and
     * port, or, if it changed networks, from any port there. A new port at the address it is at
     * now is never one it left, only its NAT's.
     */
    /* package */ boolean isJustLeft(
            final InetSocketAddress source,
            final long now) {
        if (leftAddress_ == null || now - leftAt_ >= LEFT_ADDRESS_GRACE_MILLIS || source.equals(address_)) {
            return false;
        }

        final InetAddress address = source.getAddress();
        return source.equals(leftAddress_)
                || address.equals(leftAddress_.getAddress()) && !address.equals(address_.getAddress());
    }

}
