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

import javax.annotation.Nullable;
import java.util.Locale;

import static com.google.common.base.Preconditions.checkNotNull;
import static espresso.engine.crypto.Bytes.u16;

/**
 * Reads the server name (SNI, RFC 6066) from the start of a TLS connection: the client's
 * ClientHello, which names the host it is connecting to in the clear. A ClientHello with a
 * post-quantum key share is about 1.8 KB, more than one segment, so the caller collects the
 * connection's first bytes and asks again until the answer is known.
 *
 * <p>The bytes come from the client, so they are untrusted: every length is checked against the
 * bytes there are, and anything that isn't a well-formed ClientHello is {@link Status#NONE}.
 */
final class Sni {

    /**
     * The most of a connection's first bytes worth collecting: a ClientHello this long without
     * its server name won't have one.
     */
    /* package */ static final int MAX_CLIENT_HELLO = 8192;

    private static final int CONTENT_HANDSHAKE = 0x16;
    private static final int TLS_MAJOR = 0x03;
    private static final int HANDSHAKE_CLIENT_HELLO = 0x01;
    private static final int RECORD_HEADER = 5;
    private static final int HANDSHAKE_HEADER = 4;
    private static final int VERSION_AND_RANDOM = 2 + 32;
    private static final int EXTENSION_SERVER_NAME = 0;
    private static final int NAME_TYPE_HOST = 0;
    private static final int MAX_NAME = 253;

    private static final Result MORE = new Result(Status.MORE, null);
    private static final Result NONE = new Result(Status.NONE, null);

    /**
     * How far parsing got.
     */
    /* package */ enum Status {
        /**
         * The ClientHello isn't all here yet.
         */
        MORE,
        /**
         * Not TLS, or a ClientHello without a server name.
         */
        NONE,
        /**
         * The server name was found.
         */
        FOUND
    }

    /**
     * What parsing found.
     *
     * <p>{@code status}: how far it got. {@code name}: the server name, lower case, if
     * {@link Status#FOUND}; else null.
     */
    /* package */ record Result(
            Status status,
            @Nullable String name) {

        /* package */ Result {
            checkNotNull(status, "Status cannot be null.");
        }

    }

    private Sni() {
    }

    /**
     * Looks for the server name in a connection's first {@code length} bytes.
     */
    /* package */ static Result parse(
            final byte[] bytes,
            final int length) {
        if (length < 1) {
            return MORE;
        }

        if (Byte.toUnsignedInt(bytes[0]) != CONTENT_HANDSHAKE) {
            return NONE;
        }

        if (length < RECORD_HEADER) {
            return MORE;
        }

        final int record = u16(bytes, 3);
        if (Byte.toUnsignedInt(bytes[1]) != TLS_MAJOR || RECORD_HEADER + record > MAX_CLIENT_HELLO) {
            return NONE;
        }

        if (length < RECORD_HEADER + record) {
            return MORE;
        }

        final int end = RECORD_HEADER + record;
        int at = RECORD_HEADER;
        if (at + HANDSHAKE_HEADER > end || Byte.toUnsignedInt(bytes[at]) != HANDSHAKE_CLIENT_HELLO) {
            return NONE;
        }

        at = skipToExtensions(bytes, at + HANDSHAKE_HEADER + VERSION_AND_RANDOM, end);
        if (at < 0) {
            return NONE;
        }

        final int extensionsEnd = Math.min(end, at + 2 + u16(bytes, at));
        at += 2;
        while (at + 4 <= extensionsEnd) {
            final int type = u16(bytes, at);
            final int size = u16(bytes, at + 2);
            at += 4;
            if (at + size > extensionsEnd) {
                return NONE;
            }

            if (type == EXTENSION_SERVER_NAME) {
                return serverName(bytes, at, at + size);
            }

            at += size;
        }

        return NONE;
    }

    /**
     * The host name in a server_name extension's data, {@code [from, to)}.
     */
    private static Result serverName(
            final byte[] bytes,
            final int from,
            final int to) {
        // A list (2 byte length) of entries: type (1), length (2), name.
        int at = from + 2;
        while (at + 3 <= to) {
            final int type = Byte.toUnsignedInt(bytes[at]);
            final int size = u16(bytes, at + 1);
            at += 3;
            if (at + size > to) {
                return NONE;
            }

            if (type == NAME_TYPE_HOST) {
                if (size == 0 || size > MAX_NAME) {
                    return NONE;
                }

                final StringBuilder name = new StringBuilder(size);
                for (int i = at; i < at + size; i++) {
                    final char c = (char) Byte.toUnsignedInt(bytes[i]);
                    if (c != '.' && !Dns.isHostChar(c)) {
                        return NONE;
                    }

                    name.append(c);
                }

                final String host = name.toString().toLowerCase(Locale.ROOT);
                return new Result(Status.FOUND, host);
            }

            at += size;
        }

        return NONE;
    }

    /**
     * Where a ClientHello's extensions length is, given where its session id starts: the session
     * id, cipher suites and compression methods each skipped by its length. -1 if any of them, or
     * the extensions length, runs past {@code end}.
     */
    private static int skipToExtensions(
            final byte[] bytes,
            final int from,
            final int end) {
        int at = from;
        if (at + 1 > end) {
            return -1;
        }

        at += 1 + Byte.toUnsignedInt(bytes[at]);
        if (at + 2 > end) {
            return -1;
        }

        at += 2 + u16(bytes, at);
        if (at + 1 > end) {
            return -1;
        }

        at += 1 + Byte.toUnsignedInt(bytes[at]);
        if (at + 2 > end) {
            return -1;
        }

        return at;
    }

}
