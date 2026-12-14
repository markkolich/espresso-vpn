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

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;

public final class SniTest {

    @Test
    public void findsTheServerNameAfterOtherExtensionsTest() {
        final byte[] hello = TestMessages.clientHello("Gateway.iCloud.com", 100);
        final Sni.Result result = Sni.parse(hello, hello.length);
        assertEquals(Sni.Status.FOUND, result.status());
        assertEquals("gateway.icloud.com", result.name());
    }

    @Test
    public void asksForMoreUntilTheClientHelloIsAllThereTest() {
        // About the size of one with a post-quantum key share: more than one segment.
        final byte[] hello = TestMessages.clientHello("example.com", 1_700);
        assertEquals(Sni.Status.MORE, Sni.parse(hello, 1_360).status());
        assertEquals(Sni.Status.MORE, Sni.parse(hello, 3).status());
        assertEquals("example.com", Sni.parse(hello, hello.length).name());
    }

    @Test
    public void anythingElseHasNoneTest() {
        final byte[] http = "GET / HTTP/1.1\r\n".getBytes(StandardCharsets.US_ASCII);
        assertEquals(Sni.Status.NONE, Sni.parse(http, http.length).status());
        final byte[] hello = TestMessages.clientHello("example.com", 10);
        // Too long a record to be worth collecting.
        final byte[] huge = hello.clone();
        huge[3] = (byte) 0xFF;
        assertEquals(Sni.Status.NONE, Sni.parse(huge, huge.length).status());

        // Every truncation of the extensions is either incomplete or has no name; never an exception.
        for (int length = 0; length <= hello.length; length++) {
            final byte[] cut = Arrays.copyOf(hello, hello.length);
            cut[3] = (byte) ((length - 5) >>> 8);
            cut[4] = (byte) (length - 5);
            Sni.parse(cut, Math.max(0, length));
        }

        // A host name with a character no host name has.
        final byte[] odd = TestMessages.clientHello("exa<ple.com", 10);
        assertEquals(Sni.Status.NONE, Sni.parse(odd, odd.length).status());
    }

}
