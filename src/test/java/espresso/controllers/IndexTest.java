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

package espresso.controllers;

import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;

public final class IndexTest {

    @Test
    public void formatsBytes() {
        assertEquals("0 B", Index.bytes(0L));
        assertEquals("1023 B", Index.bytes(1023L));
        assertEquals("1.0 KiB", Index.bytes(1024L));
        assertEquals("1.4 MiB", Index.bytes(1_488_469L));
        assertEquals("2.0 GiB", Index.bytes(2L * 1024 * 1024 * 1024));
    }

    @Test
    public void formatsAddresses() {
        assertEquals("192.168.1.10:53", Index.address(new InetSocketAddress("192.168.1.10", 53)));
        assertEquals("[::]:500", Index.address(new InetSocketAddress("::", 500)));
    }

    @Test
    public void formatsDurations() {
        assertEquals("0s", Index.duration(Duration.ZERO));
        assertEquals("45s", Index.duration(Duration.ofSeconds(45)));
        assertEquals("3m 07s", Index.duration(Duration.ofSeconds(187)));
        assertEquals("2h 05m", Index.duration(Duration.ofMinutes(125)));
        assertEquals("1d 02h 03m", Index.duration(Duration.ofMinutes(24 * 60 + 2 * 60 + 3)));
        assertEquals("0s", Index.duration(Duration.ofSeconds(-5)));
    }

}
