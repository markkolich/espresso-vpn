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

package espresso;

import com.fasterxml.jackson.databind.JsonNode;
import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import com.google.common.collect.Lists;
import espresso.engine.ike.NotifyType;
import espresso.engine.ike.Payload;
import espresso.engine.ike.PayloadType;
import espresso.engine.ike.payload.NotifyPayload;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Limits per device, not per virtual IP: a device's share of the buffer budget, so one device
 * holding data it never reads can't stall the others' TCP, and its flow limit across every IKE SA
 * it has (each with its own virtual IP). Each TCP connection to the echo server is sent 1 MiB.
 */
public final class DeviceLimitsEndToEndTest extends AbstractEndToEndTest {

    private static final int BURST = 1024 * 1024;
    private static final long BUDGET = 512L * 1024L;
    private static final long SHARE = 128L * 1024L;
    private static final int MAX_FLOWS = 4;
    private static final String ALICE_PSK = "alice-test-key-0123456789abcdef";
    private static final String BOB = "bob@example.com";
    private static final String BOB_PSK = "bob-test-key-0123456789abcdef";

    private EchoServers servers_;

    public DeviceLimitsEndToEndTest() {
        super("espresso-test.conf");
    }

    @Override
    protected Map<String, String> systemProperties() throws IOException {
        servers_ = EchoServers.start(BURST);
        return ImmutableMap.of(
                "espresso.network.dns", "127.0.0.1:" + servers_.getPort(),
                "espresso.network.max-buffered-bytes", String.valueOf(BUDGET),
                "espresso.network.max-buffered-bytes-per-device", String.valueOf(SHARE),
                "espresso.network.max-flows-per-client", String.valueOf(MAX_FLOWS));
    }

    @AfterAll
    public void stopServers() {
        servers_.close();
    }

    /**
     * Without shares, alice's downloads that she never reads would take the whole budget (512 KiB
     * here), and bob's connection would get nothing until hers closed.
     */
    @Test
    public void oneDeviceIsHeldToItsShareAndAnotherStillDownloadsTest() throws Exception {
        try (TestIkeInitiator alice = new TestIkeInitiator(ikeAddress_, natTraversalAddress_);
                TestIkeInitiator bob = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            alice.connect("alice", ALICE_PSK);
            bob.connect(BOB, BOB_PSK);
            final List<TunnelTcpClient> flows = Lists.newArrayList();
            for (int i = 0; i < MAX_FLOWS; i++) {
                final TunnelTcpClient flow = new TunnelTcpClient(alice, alice.getVirtualIp(), 45000 + i, GATEWAY, 53);
                flow.connect();
                flows.add(flow);
            }

            Thread.sleep(1_000L);

            final long buffered = bufferedBytes();
            assertTrue(buffered > 0L, "the stack is holding data for alice");
            // At most a byte per pull past it: a read buffer can't be empty.
            assertTrue(buffered <= SHARE + MAX_FLOWS, "buffered " + buffered + " bytes for alice, more than her "
                    + SHARE + " byte share");

            final TunnelTcpClient download = new TunnelTcpClient(bob, bob.getVirtualIp(), 46000, GATEWAY, 53);
            download.connect();
            assertEquals(BURST, download.read(BURST).length, "bob's download isn't stalled by alice's");
            download.reset();
            flows.add(download);

            closeAll(flows);
        }
    }

    /**
     * A device with two IKE SAs has two virtual IPs; its flows are limited across both. The limit
     * used to be per virtual IP, so 4 IKE SAs got 4 times as many flows.
     */
    @Test
    public void deviceFlowLimitCoversAllOfItsAddressesTest() throws Exception {
        try (TestIkeInitiator first = new TestIkeInitiator(ikeAddress_, natTraversalAddress_);
                TestIkeInitiator second = new TestIkeInitiator(ikeAddress_, natTraversalAddress_);
                TestIkeInitiator bob = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            // Without INITIAL_CONTACT, the second connection doesn't replace the first.
            first.connect("alice", ALICE_PSK, DeviceLimitsEndToEndTest::withoutInitialContact);
            second.connect("alice", ALICE_PSK, DeviceLimitsEndToEndTest::withoutInitialContact);
            bob.connect(BOB, BOB_PSK);
            assertNotEquals(first.getVirtualIp(), second.getVirtualIp());

            final List<TunnelTcpClient> flows = Lists.newArrayList();
            for (int i = 0; i < MAX_FLOWS / 2; i++) {
                for (final TestIkeInitiator phone : ImmutableList.of(first, second)) {
                    final TunnelTcpClient flow = new TunnelTcpClient(phone, phone.getVirtualIp(),
                            47000 + flows.size(), GATEWAY, 53);
                    flow.connect();
                    flows.add(flow);
                }
            }

            final TunnelTcpClient oneTooMany = new TunnelTcpClient(second, second.getVirtualIp(), 47100, GATEWAY,
                    53);
            assertThrows(IOException.class, oneTooMany::connect, "alice already has 4 flows across her two IPs");

            final TunnelTcpClient bobs = new TunnelTcpClient(bob, bob.getVirtualIp(), 47200, GATEWAY, 53);
            bobs.connect();
            flows.add(bobs);
            closeAll(flows);
        }
    }

    /**
     * Each write of client data upstream is charged its bytes plus a fixed overhead until it
     * completes: many small segments must all be released again, overhead included.
     */
    @Test
    public void smallUploadsAreReleasedWithWhatTheyCostTest() throws Exception {
        try (TestIkeInitiator bob = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            bob.connect(BOB, BOB_PSK);
            final TunnelTcpClient upload = new TunnelTcpClient(bob, bob.getVirtualIp(), 48000, GATEWAY, 53);
            upload.connect();
            // The server's burst first: until it is read, it fills bob's share and the window
            // closes, and this client doesn't resend what a closed window drops.
            assertEquals(BURST, upload.read(BURST).length);
            final int segments = 200;

            for (int i = 0; i < segments; i++) {
                upload.send(new byte[]{(byte) i});
            }

            // Each byte echoed: the server read every segment.
            final byte[] received = upload.read(segments);
            assertEquals(segments, received.length);
            for (int i = 0; i < segments; i++) {
                assertEquals((byte) i, received[i]);
            }

            closeAll(ImmutableList.of(upload));
        }
    }

    private void closeAll(
            final List<TunnelTcpClient> flows) throws Exception {
        for (final TunnelTcpClient flow : flows) {
            flow.reset();
        }

        final long deadline = System.currentTimeMillis() + 5_000L;
        while (stats().path("tcpFlows").asInt() > 0 && System.currentTimeMillis() < deadline) {
            Thread.sleep(25L);
        }

        assertEquals(0, stats().path("tcpFlows").asInt());
        assertEquals(0L, bufferedBytes(), "nothing is left accounted once every connection is closed");
    }

    private static List<Payload> withoutInitialContact(
            final List<Payload> payloads) {
        return payloads.stream()
                .filter(p -> p.type() != PayloadType.NOTIFY
                        || NotifyPayload.parse(p.body()).type() != NotifyType.INITIAL_CONTACT)
                .collect(ImmutableList.toImmutableList());
    }

    private JsonNode stats() throws Exception {
        return getJson("/status").path("ike").path("stats");
    }

    private long bufferedBytes() throws Exception {
        return stats().path("bufferedBytes").asLong();
    }

}
