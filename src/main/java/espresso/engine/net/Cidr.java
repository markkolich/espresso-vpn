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

package espresso.engine.net;

/**
 * An IPv4 network in CIDR notation, e.g. {@code 10.77.0.0/24}. Addresses are ints in network
 * byte order (the most significant byte is the first octet).
 *
 * <p>{@code network}: the network address, with host bits zero. {@code prefixLength}: the prefix
 * length, 0 to 32.
 */
public record Cidr(
        int network,
        int prefixLength) {

    private static final int BITS = 32;

    public static Cidr parse(
            final String value) {
        final int slash = value.indexOf('/');
        if (slash < 0) {
            throw new IllegalArgumentException("Not a CIDR: " + value);
        }

        final int address = Ipv4.parse(value.substring(0, slash));
        final int prefix = Integer.parseInt(value.substring(slash + 1));
        if (prefix < 0 || prefix > BITS) {
            throw new IllegalArgumentException("Invalid prefix length: " + value);
        }

        return new Cidr(address & mask(prefix), prefix);
    }

    public boolean contains(
            final int address) {
        return (address & mask(prefixLength)) == network;
    }

    /**
     * Whether every address of {@code other} is in this network.
     */
    public boolean covers(
            final Cidr other) {
        return prefixLength <= other.prefixLength && contains(other.network);
    }

    /**
     * The network's last address (the broadcast address, for prefixes shorter than /31).
     */
    public int last() {
        return network | ~mask(prefixLength);
    }

    public long size() {
        return 1L << (BITS - prefixLength);
    }

    @Override
    public String toString() {
        return Ipv4.format(network) + "/" + prefixLength;
    }

    private static int mask(
            final int prefixLength) {
        return prefixLength == 0 ? 0 : -1 << (BITS - prefixLength);
    }

}
