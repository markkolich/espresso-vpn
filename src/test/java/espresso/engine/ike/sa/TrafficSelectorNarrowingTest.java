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

import com.google.common.collect.ImmutableList;
import espresso.engine.ike.payload.TsPayload;
import espresso.engine.ike.payload.TsPayload.TrafficSelector;
import espresso.engine.net.Cidr;
import espresso.engine.net.Ipv4;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class TrafficSelectorNarrowingTest {

    private static final TrafficSelector EVERYTHING = TrafficSelector.ipv4(0, -1);

    @Test
    public void fullTunnelKeepsWhatTheClientOfferedTest() {
        assertEquals(ImmutableList.of("0.0.0.0-255.255.255.255"),
                narrow(ImmutableList.of(EVERYTHING), "0.0.0.0/0"));
    }

    @Test
    public void splitTunnelNarrowsToEachRouteTest() {
        assertEquals(ImmutableList.of("192.168.1.0-192.168.1.255", "10.77.0.0-10.77.0.255"),
                narrow(ImmutableList.of(EVERYTHING), "192.168.1.0/24", "10.77.0.0/24"));
    }

    @Test
    public void narrowsToTheOverlapAndKeepsProtocolAndPortsTest() {
        final TrafficSelector offered = new TrafficSelector(TsPayload.TS_IPV4_ADDR_RANGE, 6, 443, 443,
                Ipv4.toBytes(Ipv4.parse("192.168.1.128")), Ipv4.toBytes(Ipv4.parse("192.168.4.10")));
        final TsPayload tsr = IkeAuthExchange.narrowResponder(new TsPayload(ImmutableList.of(offered)),
                ImmutableList.of(Cidr.parse("192.168.1.0/24"), Cidr.parse("10.0.0.0/8"))).orElseThrow();
        assertEquals(1, tsr.selectors().size());
        final TrafficSelector narrowed = tsr.selectors().get(0);
        assertEquals("192.168.1.128", Ipv4.format(narrowed.startIpv4()));
        assertEquals("192.168.1.255", Ipv4.format(narrowed.endIpv4()));
        assertEquals(6, narrowed.ipProtocol());
        assertEquals(443, narrowed.startPort());
        assertEquals(443, narrowed.endPort());
    }

    @Test
    public void unsignedRangesAboveTheSignBitTest() {
        assertEquals(ImmutableList.of("200.0.0.0-200.0.0.255"),
                narrow(ImmutableList.of(TrafficSelector.ipv4(Ipv4.parse("128.0.0.0"), -1)), "200.0.0.0/24"));
    }

    @Test
    public void nothingInCommonIsUnacceptableTest() {
        final TsPayload offered = new TsPayload(ImmutableList.of(
                TrafficSelector.ipv4(Ipv4.parse("10.0.0.0"), Ipv4.parse("10.255.255.255"))));
        assertTrue(IkeAuthExchange.narrowResponder(offered, ImmutableList.of(Cidr.parse("192.168.1.0/24"))).isEmpty());
    }

    @Test
    public void manyOfferedSelectorsCannotOverflowThePayloadTest() {
        final List<TrafficSelector> offered = ImmutableList.copyOf(java.util.Collections.nCopies(200, EVERYTHING));
        final TsPayload tsr = IkeAuthExchange.narrowResponder(new TsPayload(offered),
                ImmutableList.of(Cidr.parse("10.0.0.0/8"), Cidr.parse("192.168.0.0/16"))).orElseThrow();
        assertEquals(64, tsr.selectors().size());
        assertEquals(64, TsPayload.parse(tsr.encode()).selectors().size());
    }

    private static List<String> narrow(
            final List<TrafficSelector> offered,
            final String... routes) {
        final List<Cidr> cidrs = java.util.Arrays.stream(routes).map(Cidr::parse)
                .collect(ImmutableList.toImmutableList());
        return IkeAuthExchange.narrowResponder(new TsPayload(offered), cidrs).orElseThrow().selectors().stream()
                .map(ts -> Ipv4.format(ts.startIpv4()) + "-" + Ipv4.format(ts.endIpv4()))
                .collect(ImmutableList.toImmutableList());
    }

}
