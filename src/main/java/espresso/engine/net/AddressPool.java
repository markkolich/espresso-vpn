/*
 * Copyright (c) 2026 Mark S. Kolich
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

package espresso.engine.net;

import com.google.common.collect.Maps;

import java.util.BitSet;
import java.util.Map;
import java.util.OptionalInt;

/**
 * The pool of virtual IPv4 addresses handed to clients in the CP payload. The first host
 * address is the gateway (Espresso's own address inside the tunnel, which answers ping and
 * DNS); clients get the rest. A client identity gets the same address back on reconnect when
 * it is still free. Confined to the event loop.
 */
public final class AddressPool {

    private final Cidr cidr_;
    private final int gateway_;
    private final int first_;
    private final int size_;
    private final BitSet used_;
    private final Map<String, Integer> lastByIdentity_;

    public AddressPool(
            final Cidr cidr) {
        lastByIdentity_ = Maps.newHashMap();

        if (cidr.prefixLength() > 29) {
            throw new IllegalArgumentException("Address pool " + cidr + " is too small; use /29 or larger");
        }

        cidr_ = cidr;
        gateway_ = cidr.network() + 1;
        first_ = cidr.network() + 2;
        // Excludes the network, gateway and broadcast addresses.
        size_ = (int) (cidr.size() - 3);
        used_ = new BitSet(size_);
    }

    public Cidr getCidr() {
        return cidr_;
    }

    /**
     * Espresso's own address inside the tunnel.
     */
    public int getGateway() {
        return gateway_;
    }

    public OptionalInt allocate(
            final String identity) {
        final Integer previous = lastByIdentity_.get(identity);
        if (previous != null && !used_.get(previous - first_)) {
            used_.set(previous - first_);
            return OptionalInt.of(previous);
        }

        final int index = used_.nextClearBit(0);
        if (index >= size_) {
            return OptionalInt.empty();
        }

        used_.set(index);
        final int address = first_ + index;
        lastByIdentity_.put(identity, address);

        return OptionalInt.of(address);
    }

    public void release(
            final int address) {
        final int index = address - first_;
        if (index >= 0 && index < size_) {
            used_.clear(index);
        }
    }

    public int inUse() {
        return used_.cardinality();
    }

}
