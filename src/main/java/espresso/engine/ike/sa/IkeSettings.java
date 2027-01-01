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

import espresso.engine.net.Cidr;

import java.util.List;
import java.util.Optional;
import java.util.function.Function;
import java.util.function.Predicate;

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * The {@link IkeResponder}'s settings.
 *
 * <p>{@code serverIdentity}: our IDr, which must equal the profile's RemoteIdentifier.
 * {@code psks}: the pre-shared key for a client identity (IDi), if the client is known.
 * {@code mobike}: whether to agree to MOBIKE (RFC 4555). {@code halfOpenLimit}: the most IKE
 * SAs allowed to wait for IKE_AUTH at once; past it, a new one evicts the one that has waited
 * longest. {@code halfOpenTimeoutMillis}: how long an IKE SA may wait for IKE_AUTH.
 * {@code idleTimeoutMillis}: how long an established IKE SA may go without hearing from the
 * client (IKE or ESP) before it is deleted. {@code dnsServer}: the DNS server handed out in the
 * CP payload. {@code cookieThreshold}: once this many IKE SAs are half-open, a new IKE_SA_INIT
 * must first return a COOKIE (RFC 7296 2.6), which a spoofed source cannot.
 * {@code halfOpenPerAddress}: the most half-open IKE SAs one source IP may hold without
 * answering a COOKIE, and again the most it may hold that did. {@code routes}: what TSr is
 * narrowed to: {@code 0.0.0.0/0} for a full tunnel, or the split tunnel's networks plus the
 * pool. {@code ppks}: the post-quantum preshared key (RFC 8784) for a client identity, if it
 * has one. {@code ppkConfigured}: whether any client has one, and so whether to agree to
 * USE_PPK. {@code disabled}: whether a client identity is disabled: it is refused even with the
 * right keys; read on the event loop.
 */
public record IkeSettings(
        String serverIdentity,
        Function<String, Optional<byte[]>> psks,
        boolean mobike,
        int halfOpenLimit,
        long halfOpenTimeoutMillis,
        long idleTimeoutMillis,
        int dnsServer,
        int cookieThreshold,
        int halfOpenPerAddress,
        List<Cidr> routes,
        Function<String, Optional<Ppk>> ppks,
        boolean ppkConfigured,
        int keyExchangeRate,
        int keyExchangeRatePerAddress,
        Predicate<String> disabled) {

    public IkeSettings {
        checkNotNull(serverIdentity, "Server identity cannot be null.");
        checkNotNull(psks, "Psks cannot be null.");
        checkNotNull(routes, "Routes cannot be null.");
        checkNotNull(ppks, "Ppks cannot be null.");
        checkNotNull(disabled, "Disabled cannot be null.");
    }

    /**
     * A client's post-quantum preshared key (RFC 8784).
     *
     * <p>{@code required}: whether the client must use it: true refuses to authenticate it without.
     */
    public record Ppk(
            byte[] key,
            boolean required) {

        public Ppk {
            checkNotNull(key, "Key cannot be null.");
        }

    }

}
