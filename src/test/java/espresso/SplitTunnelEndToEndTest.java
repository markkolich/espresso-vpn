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

package espresso;

import com.fasterxml.jackson.databind.JsonNode;
import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.PayloadType;
import espresso.engine.ike.payload.TsPayload;
import espresso.engine.net.Ipv4;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * A split tunnel ({@code espresso.network.routes}): TSr is narrowed to the configured network
 * plus the pool, so iOS routes only those through the tunnel, and Espresso drops packets the
 * client sends anywhere else.
 */
public final class SplitTunnelEndToEndTest extends AbstractEndToEndTest {

    public SplitTunnelEndToEndTest() {
        super("espresso-test.conf");
    }

    @Override
    protected Map<String, String> systemProperties() {
        return ImmutableMap.of("espresso.network.routes.0", "192.0.2.0/24");
    }

    @Test
    public void onlyTheRoutesAndThePoolGoThroughTheTunnelTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            final IkeMessage auth = phone.connect("alice", "alice-test-key-0123456789abcdef");
            final TsPayload tsr = TsPayload.parse(AbstractTestIkeInitiator.body(auth, PayloadType.TSR));
            // The client offered everything; the pool is added so the gateway's DNS still works.
            assertEquals(ImmutableList.of("192.0.2.0-192.0.2.255", "10.77.0.0-10.77.0.255"), ranges(tsr));
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 1)).source());

            final long outside = stat("espOutsideSelectors");
            final long refused = stat("netRefused");
            // Outside the routes: dropped before the network stack sees it.
            phone.sendPacket(echoRequestTo(phone, Ipv4.parse("198.51.100.1")));
            // Inside them: handed to the network stack, which answers ping only for the gateway.
            phone.sendPacket(echoRequestTo(phone, Ipv4.parse("192.0.2.1")));
            // The loop handles packets in order, so once this reply is back both have been seen.
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 2)).source());
            assertEquals(outside + 1, stat("espOutsideSelectors"));
            assertEquals(refused + 1, stat("netRefused"));
            phone.disconnect();
        }
    }

    private static List<String> ranges(
            final TsPayload tsr) {
        return tsr.selectors().stream()
                .map(ts -> Ipv4.format(ts.startIpv4()) + "-" + Ipv4.format(ts.endIpv4()))
                .collect(ImmutableList.toImmutableList());
    }

    private static byte[] echoRequestTo(
            final TestIkeInitiator phone,
            final int destination) {
        final byte[] packet = echoRequest(phone, 99);
        ByteBuffer.wrap(packet).putInt(16, destination);
        Ipv4.writeHeader(packet, Ipv4.PROTOCOL_ICMP, phone.getVirtualIp(), destination, 99);

        return packet;
    }

    private long stat(
            final String name) throws Exception {
        final JsonNode stats = getJson("/status").path("ike").path("stats");
        return stats.path(name).asLong();
    }

}
