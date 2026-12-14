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

import com.google.common.primitives.Bytes;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.util.Arrays;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class ClientSubnetTest {

    private static final int DEVICE = Ipv4.parse("10.77.0.2");
    private static final int OPT = 41;
    private static final byte[] COOKIE = {0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8};

    /**
     * Where a query's OPT record starts: after the header and example.com's question.
     */
    private static final int OPT_OFFSET = 12 + 13 + 4;

    @Test
    public void addsAnOptRecordToAQueryWithoutTest() {
        final byte[] query = query(0x1234, 0, null);
        final ClientSubnet.Tagged tagged = ClientSubnet.tag(query, DEVICE);
        assertNotNull(tagged);
        assertTrue(tagged.optAdded());
        final byte[] sent = tagged.query();
        assertArrayEquals(Arrays.copyOfRange(query, 12, query.length), Arrays.copyOfRange(sent, 12, query.length),
                "the question as it was");
        assertEquals(1, u16(sent, 10), "one additional record");
        final int opt = query.length;

        assertEquals(0, sent[opt], "owned by the root");
        assertEquals(OPT, u16(sent, opt + 1));
        assertEquals(512, u16(sent, opt + 3), "no more than a query without EDNS accepts");
        assertEquals(0, u16(sent, opt + 5) | u16(sent, opt + 7), "no DO bit, version 0");
        assertArrayEquals(ecs(10, 77, 0, 2), Arrays.copyOfRange(sent, opt + 11, sent.length));
        assertEquals(12, u16(sent, opt + 9));
    }

    /**
     * A query with an OPT record keeps it, its payload size, DO bit and other options; a Client
     * Subnet option of the device's own is replaced, so it can't name another device.
     */
    @Test
    public void replacesTheDevicesOwnClientSubnetInItsOptRecordTest() {
        final byte[] query = query(7, 4096, Bytes.concat(COOKIE, ecs(10, 9, 9, 9)));
        final ClientSubnet.Tagged tagged = ClientSubnet.tag(query, DEVICE);
        assertNotNull(tagged);
        assertFalse(tagged.optAdded());
        final byte[] sent = tagged.query();
        final int opt = OPT_OFFSET;
        assertEquals(4096, u16(sent, opt + 3));
        assertEquals(0x8000, u16(sent, opt + 7), "the DO bit kept");
        assertArrayEquals(Bytes.concat(COOKIE, ecs(10, 77, 0, 2)), Arrays.copyOfRange(sent, opt + 11, sent.length));
        assertEquals(COOKIE.length + 12, u16(sent, opt + 9));
    }

    @Test
    public void leavesUnusualQueriesAsTheyAreTest() {
        final byte[] plain = query(1, 0, null);
        assertNull(ClientSubnet.tag(withFlags(plain, 0x8180), DEVICE), "a response");
        assertNull(ClientSubnet.tag(withFlags(plain, 0x2900), DEVICE), "an UPDATE, say (opcode 5)");
        assertNull(ClientSubnet.tag(withCount(plain, 4, 2), DEVICE), "two questions");
        assertNull(ClientSubnet.tag(withCount(plain, 6, 1), DEVICE), "an answer record in a query");
        assertNull(ClientSubnet.tag(Bytes.concat(plain, new byte[] {9}), DEVICE), "trailing bytes");
        assertNull(ClientSubnet.tag(Arrays.copyOf(plain, plain.length - 1), DEVICE), "truncated");
        assertNull(ClientSubnet.tag(new byte[5], DEVICE), "shorter than a header");
        final byte[] withOpt = query(1, 1232, null);
        assertNull(ClientSubnet.tag(withCount(Bytes.concat(withOpt, tsig()), 10, 2), DEVICE),
                "a signed query (TSIG after the OPT record): changing it would break the signature");
        final byte[] notOpt = withOpt.clone();

        notOpt[plain.length + 2] = (byte) 250;
        assertNull(ClientSubnet.tag(notOpt, DEVICE), "an additional record that isn't OPT");
        assertNull(ClientSubnet.tag(query(1, 1232, new byte[] {0, 8, 0, 9, 1}), DEVICE), "a malformed option");
    }

    @Test
    public void takesTheOptRecordOutOfAnAnswerTest() {
        final byte[] answer = answer(true);
        final byte[] stripped = ClientSubnet.withoutOpt(answer);
        assertArrayEquals(withCount(answer(false), 10, 0), stripped);
        assertEquals(0, u16(stripped, 10));
    }

    @Test
    public void leavesAnAnswerWithoutATrailingOptRecordAsItIsTest() {
        final byte[] noOpt = withCount(answer(false), 10, 0);
        assertSame(noOpt, ClientSubnet.withoutOpt(noOpt));
        final byte[] optNotLast = withCount(Bytes.concat(answer(true), tsig()), 10, 2);
        assertSame(optNotLast, ClientSubnet.withoutOpt(optNotLast));
        final byte[] truncated = Arrays.copyOf(answer(true), answer(true).length - 3);

        assertSame(truncated, ClientSubnet.withoutOpt(truncated));
        final byte[] query = query(1, 1232, null);
        assertSame(query, ClientSubnet.withoutOpt(query), "not an answer");
    }

    /**
     * Whatever a device sends, or a resolver answers: never an exception.
     */
    @Test
    public void neverThrowsOnGarbageTest() {
        final Random random = new Random(42L);
        final byte[] base = answer(true);
        for (int i = 0; i < 20_000; i++) {
            final byte[] bytes = i % 2 == 0 ? new byte[random.nextInt(64)] : base.clone();
            if (i % 2 == 0) {
                random.nextBytes(bytes);
            } else {
                bytes[random.nextInt(bytes.length)] = (byte) random.nextInt(256);
            }

            ClientSubnet.tag(bytes, DEVICE);
            ClientSubnet.withoutOpt(bytes);
        }
    }

    // Messages

    /**
     * A standard query for example.com A, with an OPT record offering {@code udpPayload} bytes
     * with the DO bit and {@code options}, unless {@code udpPayload} is 0.
     */
    private static byte[] query(
            final int id,
            final int udpPayload,
            final byte[] options) {
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        u16(out, id);
        u16(out, 0x0100);
        u16(out, 1);
        u16(out, 0);
        u16(out, 0);
        u16(out, udpPayload == 0 ? 0 : 1);
        out.writeBytes(new byte[] {7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0});
        u16(out, 1);
        u16(out, 1);
        if (udpPayload != 0) {
            final byte[] rdata = options == null ? new byte[0] : options;
            out.write(0);
            u16(out, OPT);
            u16(out, udpPayload);
            u16(out, 0);
            u16(out, 0x8000);
            u16(out, rdata.length);
            out.writeBytes(rdata);
        }

        return out.toByteArray();
    }

    /**
     * An answer to example.com A, with a compressed name, and an OPT record last if {@code opt}.
     */
    private static byte[] answer(
            final boolean opt) {
        final byte[] query = withFlags(query(9, 0, null), 0x8180);
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(withCount(withCount(query, 6, 1), 10, opt ? 1 : 0));
        out.writeBytes(new byte[] {(byte) 0xC0, 12});
        u16(out, 1);
        u16(out, 1);
        u16(out, 0);
        u16(out, 300);
        u16(out, 4);
        out.writeBytes(new byte[] {93, (byte) 184, (byte) 215, 14});
        if (opt) {
            out.write(0);
            u16(out, OPT);
            u16(out, 1232);
            u16(out, 0);
            u16(out, 0);
            u16(out, 0);
        }

        return out.toByteArray();
    }

    /**
     * A TSIG-like record (type 250) owned by the root, with a few bytes of data.
     */
    private static byte[] tsig() {
        return new byte[] {0, 0, (byte) 250, 0, (byte) 255, 0, 0, 0, 0, 0, 3, 1, 2, 3};
    }

    private static byte[] ecs(
            final int... address) {
        final byte[] option = {0, 8, 0, 8, 0, 1, 32, 0, 0, 0, 0, 0};
        for (int i = 0; i < 4; i++) {
            option[8 + i] = (byte) address[i];
        }

        return option;
    }

    private static byte[] withFlags(
            final byte[] message,
            final int flags) {
        final byte[] changed = message.clone();
        changed[2] = (byte) (flags >>> 8);
        changed[3] = (byte) flags;

        return changed;
    }

    private static byte[] withCount(
            final byte[] message,
            final int offset,
            final int count) {
        final byte[] changed = message.clone();
        changed[offset] = (byte) (count >>> 8);
        changed[offset + 1] = (byte) count;

        return changed;
    }

    private static int u16(
            final byte[] bytes,
            final int offset) {
        return (bytes[offset] & 0xFF) << 8 | bytes[offset + 1] & 0xFF;
    }

    private static void u16(
            final ByteArrayOutputStream out,
            final int value) {
        out.write(value >>> 8);
        out.write(value);
    }

}
