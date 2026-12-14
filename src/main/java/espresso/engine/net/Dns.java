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

import com.google.common.collect.ImmutableList;

import javax.annotation.Nullable;
import java.util.List;
import java.util.Locale;

/**
 * Reads the names behind addresses out of DNS responses (RFC 1035) relayed to clients, so their
 * connections can be shown by name. Only what a client asked for and the IPv4 addresses it got:
 * a response to "api.example.com" whose answer is a CNAME chain ending in an A record maps that
 * address to "api.example.com", the name the app used.
 *
 * <p>The response comes from whatever resolver the client chose, so it is untrusted: every
 * length is checked, compression pointers may only point backwards and are followed a bounded
 * number of times, and anything malformed yields nothing.
 */
final class Dns {

    private static final int HEADER_LENGTH = 12;
    private static final int RESPONSE = 0x8000;
    private static final int RCODE_MASK = 0x000F;
    private static final int TYPE_A = 1;
    private static final int CLASS_IN = 1;
    private static final int IPV4_LENGTH = 4;
    private static final int POINTER = 0xC0;
    private static final int POINTER_MASK = 0x3FFF;
    private static final int MAX_LABEL = 63;
    private static final int MAX_NAME = 253;
    private static final int MAX_JUMPS = 16;
    private static final int TYPE_CLASS_LENGTH = 4;
    private static final int TTL_LENGTH = 4;

    /**
     * One address a client was given.
     *
     * <p>{@code name}: the name it asked for, lower case. {@code address}: the IPv4 address.
     */
    /* package */ record Answer(
            String name,
            int address) {

    }

    /**
     * Where parsing is in the message.
     */
    private static final class Cursor {

        private int at_;

        private Cursor(
                final int at) {
            at_ = at;
        }

    }

    private Dns() {
    }

    /**
     * The IPv4 addresses in a DNS response, each with the name the query asked for; empty for
     * anything that isn't a successful response to one question.
     */
    /* package */ static List<Answer> answers(
            final byte[] message) {
        if (message.length < HEADER_LENGTH) {
            return ImmutableList.of();
        }

        final int flags = u16(message, 2);
        if (!isSuccessfulResponse(flags) || u16(message, 4) != 1) {
            return ImmutableList.of();
        }

        final int answers = u16(message, 6);
        final Cursor at = new Cursor(HEADER_LENGTH);
        final String question = name(message, at);
        if (question == null || at.at_ + TYPE_CLASS_LENGTH > message.length) {
            return ImmutableList.of();
        }

        at.at_ += TYPE_CLASS_LENGTH;
        final ImmutableList.Builder<Answer> found = ImmutableList.builder();
        for (int i = 0; i < answers; i++) {
            if (name(message, at) == null) {
                break;
            }

            final int fixed = TYPE_CLASS_LENGTH + TTL_LENGTH + 2;
            if (at.at_ + fixed > message.length) {
                break;
            }

            final int type = u16(message, at.at_);
            final int dnsClass = u16(message, at.at_ + 2);
            final int length = u16(message, at.at_ + TYPE_CLASS_LENGTH + TTL_LENGTH);
            at.at_ += fixed;
            if (at.at_ + length > message.length) {
                break;
            }

            if (type == TYPE_A && dnsClass == CLASS_IN && length == IPV4_LENGTH) {
                found.add(new Answer(question, (u16(message, at.at_) << Short.SIZE) | u16(message, at.at_ + 2)));
            }

            at.at_ += length;
        }

        return found.build();
    }

    /**
     * Whether {@code c} may appear in a host name as shown: letters, digits, '-' and '_'.
     */
    /* package */ static boolean isHostChar(
            final char c) {
        return isLetterOrDigit(c) || c == '-' || c == '_';
    }

    /**
     * Reads a possibly compressed name at the cursor, moving it past the name.
     *
     * <p>Returns the name in lower case, or null if it is malformed or not a plausible host name.
     */
    @Nullable
    private static String name(
            final byte[] message,
            final Cursor at) {
        final StringBuilder name = new StringBuilder();
        int position = at.at_;
        int jumps = 0;
        boolean jumped = false;
        while (true) {
            if (position >= message.length) {
                return null;
            }

            final int length = Byte.toUnsignedInt(message[position]);
            if ((length & POINTER) == POINTER) {
                if (position + 1 >= message.length || ++jumps > MAX_JUMPS) {
                    return null;
                }

                final int target = u16(message, position) & POINTER_MASK;
                if (target >= position) {
                    // Pointers only go back to an earlier name, so they can't loop.
                    return null;
                }

                if (!jumped) {
                    at.at_ = position + 2;
                    jumped = true;
                }

                position = target;
                continue;
            }

            if (length == 0) {
                if (!jumped) {
                    at.at_ = position + 1;
                }

                return name.toString().toLowerCase(Locale.ROOT);
            }

            if (length > MAX_LABEL || position + 1 + length > message.length) {
                return null;
            }

            if (!appendLabel(message, position, length, name)) {
                return null;
            }

            if (name.length() > MAX_NAME) {
                return null;
            }

            position += 1 + length;
        }
    }

    /**
     * Appends the label of {@code length} bytes after {@code position} to {@code name}, after a
     * dot unless it is the first label; false if it holds a character no host name has.
     */
    private static boolean appendLabel(
            final byte[] message,
            final int position,
            final int length,
            final StringBuilder name) {
        if (!name.isEmpty()) {
            name.append('.');
        }

        for (int i = position + 1; i <= position + length; i++) {
            final char c = (char) Byte.toUnsignedInt(message[i]);
            if (!isHostChar(c)) {
                return false;
            }

            name.append(c);
        }

        return true;
    }

    /**
     * Whether the header's flags are those of a response that reports no error.
     */
    private static boolean isSuccessfulResponse(
            final int flags) {
        return (flags & RESPONSE) != 0 && (flags & RCODE_MASK) == 0;
    }

    private static boolean isLetterOrDigit(
            final char c) {
        return isBetween(c, 'a', 'z') || isBetween(c, 'A', 'Z') || isBetween(c, '0', '9');
    }

    private static boolean isBetween(
            final char c,
            final char low,
            final char high) {
        return c >= low && c <= high;
    }

    private static int u16(
            final byte[] bytes,
            final int at) {
        return (Byte.toUnsignedInt(bytes[at]) << Byte.SIZE) | Byte.toUnsignedInt(bytes[at + 1]);
    }

}
