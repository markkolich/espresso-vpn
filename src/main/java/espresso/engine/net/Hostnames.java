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

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The names each client's DNS lookups returned, by address: how a connection to an address is
 * shown by name when it carried none of its own (QUIC, or TCP without TLS). Bounded per client,
 * least recently used first out, and dropped with the client. Confined to the event loop.
 */
final class Hostnames {

    /**
     * Addresses remembered per client: a busy phone looks up a few hundred names an hour.
     */
    private static final int MAX_PER_CLIENT = 1024;

    private final Map<Integer, Map<Integer, String>> byClient_ = Maps.newHashMap();

    /**
     * Remembers the addresses a DNS response relayed to a client gave it.
     */
    /* package */ void learn(
            final int clientIp,
            final byte[] response) {
        for (final Dns.Answer answer : Dns.answers(response)) {
            byClient_.computeIfAbsent(clientIp, ip -> newCache()).put(answer.address(), answer.name());
        }
    }

    /**
     * The name a client looked up to get {@code address}, or null.
     */
    /* package */ String lookup(
            final int clientIp,
            final int address) {
        final Map<Integer, String> names = byClient_.get(clientIp);
        return names != null ? names.get(address) : null;
    }

    /* package */ void forget(
            final int clientIp) {
        byClient_.remove(clientIp);
    }

    private static Map<Integer, String> newCache() {
        // Access ordered, so the eldest entry is the least recently used.
        return new LinkedHashMap<>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(
                    final Map.Entry<Integer, String> eldest) {
                return size() > MAX_PER_CLIENT;
            }
        };
    }

}
