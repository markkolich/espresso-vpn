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

import com.google.common.collect.ImmutableList;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class DnsTest {

    private static final int FIRST = Ipv4.parse("17.253.144.10");
    private static final int SECOND = Ipv4.parse("17.253.144.12");

    @Test
    public void mapsEachAddressToTheNameAskedForTest() {
        // Through the CNAME, to the name the app looked up, in lower case.
        assertEquals(ImmutableList.of(new Dns.Answer("gateway.icloud.com", FIRST),
                new Dns.Answer("gateway.icloud.com", SECOND)),
                Dns.answers(TestMessages.dnsResponse("Gateway.iCloud.com", FIRST, SECOND)));
    }

    @Test
    public void ignoresQueriesAndFailuresTest() {
        final byte[] response = TestMessages.dnsResponse("example.com", FIRST);
        final byte[] query = response.clone();
        query[2] &= 0x7F;
        assertTrue(Dns.answers(query).isEmpty());
        final byte[] failure = response.clone();
        failure[3] |= 0x03;

        assertTrue(Dns.answers(failure).isEmpty(), "NXDOMAIN");
    }

    @Test
    public void survivesMalformedResponsesTest() {
        final byte[] response = TestMessages.dnsResponse("example.com", FIRST);
        // Every truncation yields at most what was complete, never an exception.
        for (int length = 0; length < response.length; length++) {
            assertTrue(Dns.answers(Arrays.copyOf(response, length)).size() <= 1);
        }

        assertEquals(1, Dns.answers(response).size());
        // A compression pointer to itself, or forwards, is refused rather than followed.
        final byte[] loop = response.clone();
        loop[12] = (byte) 0xC0;
        loop[13] = 12;
        assertTrue(Dns.answers(loop).isEmpty());
        // A name with a character no host name has.
        final byte[] odd = response.clone();

        odd[13] = '<';
        assertTrue(Dns.answers(odd).isEmpty());
    }

}
