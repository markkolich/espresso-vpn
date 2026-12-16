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

package espresso.engine.ike.sa;

import com.google.common.primitives.Longs;
import espresso.engine.crypto.Bytes;
import espresso.engine.crypto.PrfAlgorithm;
import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.NotifyType;
import espresso.engine.ike.Payload;
import espresso.engine.ike.PayloadType;
import espresso.engine.ike.payload.NotifyPayload;
import espresso.engine.loop.Scheduler;

import java.net.InetSocketAddress;
import java.security.MessageDigest;

import static com.google.common.primitives.Bytes.concat;

/**
 * The COOKIEs (RFC 7296 2.6) an {@link IkeResponder} asks for under load, before any
 * Diffie-Hellman: a real client retries with the cookie; a spoofed source never sees it.
 * Confined to the event loop.
 */
final class IkeCookies {

    private static final int COOKIE_VERSION_LENGTH = 1;
    private static final long COOKIE_SECRET_LIFETIME_MILLIS = 5 * 60_000L;

    private final Scheduler scheduler_;

    // COOKIE secrets (RFC 7296 2.6): the current one and the one before, so a cookie handed out
    // just before a rotation still verifies.
    private byte[] cookieSecret_;
    private byte[] previousCookieSecret_;
    private int cookieVersion_;
    private long cookieSecretCreatedAt_;

    /* package */ IkeCookies(
            final Scheduler scheduler) {
        cookieSecret_ = Bytes.random(32);
        previousCookieSecret_ = cookieSecret_;
        cookieSecretCreatedAt_ = Long.MIN_VALUE;

        scheduler_ = scheduler;
    }

    /**
     * {@code Cookie = VersionIDofSecret | prf(secret, Ni | IPi | SPIi)} (RFC 7296 2.6). The secret
     * rotates every few minutes; the previous one is still accepted.
     */
    /* package */ byte[] cookieFor(
            final byte[] nonceI,
            final InetSocketAddress peer,
            final long spiI) {
        rotateCookieSecret();
        return cookie(cookieVersion_, cookieSecret_, nonceI, peer, spiI);
    }

    /**
     * Whether the request starts with a COOKIE notify we issued to this peer for this nonce and
     * initiator SPI (RFC 7296 2.6: it must be the first payload).
     */
    /* package */ boolean hasValidCookie(
            final IkeMessage request,
            final byte[] nonceI,
            final InetSocketAddress peer) {
        if (request.payloads().isEmpty() || request.payloads().get(0).type() != PayloadType.NOTIFY) {
            return false;
        }

        final Payload first = request.payloads().get(0);
        final NotifyPayload notify = NotifyPayload.parse(first.body());
        if (notify.type() != NotifyType.COOKIE || notify.data().length <= COOKIE_VERSION_LENGTH) {
            return false;
        }

        rotateCookieSecret();
        final int version = Byte.toUnsignedInt(notify.data()[0]);
        final byte[] secret;
        if (version == (cookieVersion_ & 0xFF)) {
            secret = cookieSecret_;
        } else if (version == ((cookieVersion_ - 1) & 0xFF)) {
            secret = previousCookieSecret_;
        } else {
            return false;
        }

        final long spiI = request.header().initiatorSpi();
        final byte[] expected = cookie(version, secret, nonceI, peer, spiI);

        return MessageDigest.isEqual(expected, notify.data());
    }

    private void rotateCookieSecret() {
        final long now = scheduler_.now();
        if (cookieSecretCreatedAt_ == Long.MIN_VALUE) {
            cookieSecretCreatedAt_ = now;
        } else if (now - cookieSecretCreatedAt_ >= COOKIE_SECRET_LIFETIME_MILLIS) {
            previousCookieSecret_ = cookieSecret_;
            cookieSecret_ = Bytes.random(32);
            cookieVersion_ = (cookieVersion_ + 1) & 0xFF;
            cookieSecretCreatedAt_ = now;
        }
    }

    private static byte[] cookie(
            final int version,
            final byte[] secret,
            final byte[] nonceI,
            final InetSocketAddress peer,
            final long spiI) {
        final byte[] address = peer.getAddress().getAddress();
        return concat(new byte[] {(byte) version}, PrfAlgorithm.HMAC_SHA2_256.apply(secret, nonceI, address,
                Longs.toByteArray(spiI)));
    }

}
