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

package espresso.components.views;

import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

public final class FormatsTest {

    @Test
    public void formatsBytesTest() {
        assertEquals("0 B", Formats.bytes(0L));
        assertEquals("1023 B", Formats.bytes(1023L));
        assertEquals("1.0 KiB", Formats.bytes(1024L));
        assertEquals("1.4 MiB", Formats.bytes(1_488_469L));
        assertEquals("2.0 GiB", Formats.bytes(2L * 1024 * 1024 * 1024));
    }

    @Test
    public void formatsAddressesTest() {
        assertEquals("192.168.0.53:53", Formats.address(new InetSocketAddress("192.168.0.53", 53)));
        assertEquals("[::]:500", Formats.address(new InetSocketAddress("::", 500)));
    }

    @Test
    public void formatsDurationsTest() {
        assertEquals("0s", Formats.duration(Duration.ZERO));
        assertEquals("45s", Formats.duration(Duration.ofSeconds(45)));
        assertEquals("3m 07s", Formats.duration(Duration.ofSeconds(187)));
        assertEquals("2h 05m", Formats.duration(Duration.ofMinutes(125)));
        assertEquals("1d 02h 03m", Formats.duration(Duration.ofMinutes(24 * 60 + 2 * 60 + 3)));
        assertEquals("0s", Formats.duration(Duration.ofSeconds(-5)));
    }

    @Test
    public void latencyIsInMillisecondsWithADecimalWhenSmallTest() {
        assertEquals("0.8 ms", Formats.milliseconds(800L));
        assertEquals("4.2 ms", Formats.milliseconds(4_200L));
        assertEquals("38 ms", Formats.milliseconds(38_499L));
        assertEquals("1250 ms", Formats.milliseconds(1_250_000L));
    }

    @Test
    public void percentagesStayReadableTest() {
        assertEquals("0%", Formats.percent(0.0));
        assertEquals("<0.1%", Formats.percent(0.0005));
        assertEquals("0.4%", Formats.percent(0.004));
        assertEquals("12%", Formats.percent(0.123));
        assertEquals("", Charts.retransmitted(19L, 5L));
        assertEquals("0.4%", Charts.retransmitted(1_000L, 4L));
    }

    @Test
    public void ratesAreInBitsPerSecondTest() {
        // 150 MB in 15 minutes is 1.33 Mbit/s; 10 MB a second is 80 Mbit/s.
        assertEquals("1.3 Mbit/s", Formats.rate(150_000_000L, 15));
        assertEquals("80.0 Mbit/s", Formats.rate(10_000_000L * 60, 1));
        assertEquals("16 kbit/s", Formats.rate(2_000L * 60, 1));
        assertEquals("8 bit/s", Formats.rate(60L, 1));
    }

    @Test
    public void bitRatesSplitIntoNumberAndUnitTest() {
        assertArrayEquals(new String[] {"148.2", "Mbit/s"}, Formats.bitRate(148_200_000L));
        assertArrayEquals(new String[] {"512", "kbit/s"}, Formats.bitRate(512_000L));
        assertArrayEquals(new String[] {"0", "bit/s"}, Formats.bitRate(0L));
    }

}
