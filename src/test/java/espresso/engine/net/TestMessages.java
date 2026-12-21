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

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

/**
 * Builds the messages Espresso reads names from: a TLS ClientHello with a server name, and a DNS
 * response, as a client and its resolver would send them.
 */
public final class TestMessages {

    private static final int TYPE_A = 1;
    private static final int TYPE_CNAME = 5;
    private static final int RANDOM_LENGTH = 32;

    private TestMessages() {
    }

    /**
     * A TLS 1.3 style ClientHello naming {@code host}, after a padding extension of
     * {@code padding} bytes (a post-quantum key share makes a real one about 1.8 KB).
     */
    public static byte[] clientHello(
            final String host,
            final int padding) {
        final ByteArrayOutputStream body = new ByteArrayOutputStream();
        u16(body, 0x0303);
        body.writeBytes(new byte[RANDOM_LENGTH]);
        body.write(RANDOM_LENGTH);
        body.writeBytes(new byte[RANDOM_LENGTH]);
        u16(body, 4);
        u16(body, 0x1301);
        u16(body, 0x1302);
        body.write(1);
        body.write(0);

        final ByteArrayOutputStream extensions = new ByteArrayOutputStream();
        // Padding (RFC 7685) first, so the server name comes late.
        u16(extensions, 0x0015);
        u16(extensions, padding);
        extensions.writeBytes(new byte[padding]);
        final byte[] name = host.getBytes(StandardCharsets.US_ASCII);
        u16(extensions, 0x0000);
        u16(extensions, name.length + 5);
        u16(extensions, name.length + 3);

        extensions.write(0);
        u16(extensions, name.length);
        extensions.writeBytes(name);
        u16(body, extensions.size());
        body.writeBytes(extensions.toByteArray());

        final ByteArrayOutputStream record = new ByteArrayOutputStream();
        record.write(0x16);
        u16(record, 0x0301);
        u16(record, body.size() + 4);
        record.write(0x01);
        record.write(body.size() >>> 16);
        u16(record, body.size() & 0xFFFF);

        record.writeBytes(body.toByteArray());

        return record.toByteArray();
    }

    /**
     * A DNS response to an A query for {@code name}: a CNAME to "edge.example.net", then
     * {@code addresses} as its A records, with names compressed as resolvers do.
     */
    public static byte[] dnsResponse(
            final String name,
            final int... addresses) {
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        u16(out, 0x1234);
        u16(out, 0x8180);
        u16(out, 1);
        u16(out, 1 + addresses.length);
        u16(out, 0);
        u16(out, 0);
        labels(out, name);
        u16(out, TYPE_A);
        u16(out, 1);
        // The CNAME, named by a pointer to the question's name at offset 12.
        u16(out, 0xC00C);
        u16(out, TYPE_CNAME);
        u16(out, 1);
        out.writeBytes(new byte[] {0, 0, 0, 60});
        final ByteArrayOutputStream target = new ByteArrayOutputStream();
        labels(target, "edge.example.net");
        u16(out, target.size());

        final int targetAt = out.size();
        out.writeBytes(target.toByteArray());
        for (final int address : addresses) {
            u16(out, 0xC000 | targetAt);
            u16(out, TYPE_A);
            u16(out, 1);
            out.writeBytes(new byte[] {0, 0, 0, 60});
            u16(out, 4);
            u16(out, address >>> 16);
            u16(out, address & 0xFFFF);
        }

        return out.toByteArray();
    }

    private static void labels(
            final ByteArrayOutputStream out,
            final String name) {
        for (final String label : name.split("\\.")) {
            out.write(label.length());
            out.writeBytes(label.getBytes(StandardCharsets.US_ASCII));
        }

        out.write(0);
    }

    private static void u16(
            final ByteArrayOutputStream out,
            final int value) {
        out.write(value >>> 8);
        out.write(value & 0xFF);
    }

}
