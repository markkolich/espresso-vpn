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

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.UnknownHostException;

/**
 * The network a source address belongs to, for the limits on what one source may hold or spend
 * before authenticating: its /24 for IPv4, its /64 for IPv6. Counted per address, a host with a
 * whole IPv6 /64 (as most have), or a few dozen addresses next to each other, got a full allowance
 * for each address, and together took every half-open slot. Real clients are rarely more than a
 * few to a network: a family's devices behind one home router share a single address.
 */
/* package */ final class SourcePrefix {

    private static final int IPV4_PREFIX_BYTES = 3;
    private static final int IPV6_PREFIX_BYTES = 8;

    private SourcePrefix() {
    }

    /**
     * {@code address} with its host bits cleared: equal for every address in the same network.
     */
    /* package */ static InetAddress of(
            final InetAddress address) {
        final byte[] bytes = address.getAddress();
        final int keep = address instanceof Inet4Address ? IPV4_PREFIX_BYTES : IPV6_PREFIX_BYTES;
        for (int i = keep; i < bytes.length; i++) {
            bytes[i] = 0;
        }

        try {
            return InetAddress.getByAddress(bytes);
        } catch (final UnknownHostException e) {
            // Only thrown for a length other than 4 or 16, which getAddress() never returns.
            throw new IllegalStateException(e);
        }
    }

}
