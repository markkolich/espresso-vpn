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
import com.google.common.primitives.Ints;
import espresso.engine.crypto.Bytes;
import espresso.engine.ike.ExchangeType;
import espresso.engine.ike.IkeHeader;
import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.NotifyType;
import espresso.engine.ike.Payload;
import espresso.engine.ike.PayloadType;
import espresso.engine.ike.payload.KePayload;
import espresso.engine.ike.payload.NotifyPayload;
import espresso.engine.ike.payload.SaPayload;
import espresso.engine.ike.sa.IkeSa;
import org.junit.jupiter.api.Test;

import javax.annotation.Nullable;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.function.UnaryOperator;

import static com.google.common.primitives.Bytes.concat;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;


/**
 * The hardening tests of messages before authentication (IKE_SA_INIT, retransmissions, which
 * exchange may come first), and the helpers every hardening test uses. {@link
 * HardeningEndToEndTest} runs them with the rest, against one server.
 */
public abstract class AbstractHardeningEndToEndTest extends AbstractEndToEndTest {

    /* package */ static final String ALICE = "alice";
    /* package */ static final String ALICE_KEY = "alice-test-key-0123456789abcdef";

    /**
     * Long enough for the server to answer on loopback, short enough to assert silence.
     */
    /* package */ static final int SILENCE_MILLIS = 500;

    /* package */ AbstractHardeningEndToEndTest(
            final String config) {
        super(config);
    }

    /**
     * RFC 7296 2.1: the initiator's SPI is never zero.
     */
    @Test
    public void zeroInitiatorSpiCreatesNoStateTest() throws Exception {
        try (TestIkeInitiator scanner = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            final long dropped = stats().path("ikeDropped").asLong();
            final int halfOpen = stats().path("halfOpen").asInt();
            final IkeHeader header = new IkeHeader(0L, 0L, 0, 2, 0, ExchangeType.IKE_SA_INIT.getValue(),
                    IkeHeader.FLAG_INITIATOR, 0L, 0L);
            scanner.sendRaw(IkeMessage.encode(header,
                    ImmutableList.of(Payload.of(PayloadType.NONCE, Bytes.random(32)))));

            awaitStat("ikeDropped", dropped + 1);
            assertEquals(halfOpen, stats().path("halfOpen").asInt());
        }
    }

    /**
     * Libreswan CVE-2026-12413 crashed reassembling malformed IKE fragments. Espresso does not
     * offer fragmentation (RFC 7383), so an SKF payload is never reassembled: the message is
     * dropped, and the half-open SA is unaffected.
     */
    @Test
    public void ikeFragmentsAreNeverReassembledTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.initOnly();
            final long dropped = stats().path("ikeDropped").asLong();
            final byte[] fragmentBody = concat(new byte[] {0, 1, 0, 2}, Bytes.random(80));
            phone.sendRawIke(IkeMessage.encode(phone.header(ExchangeType.IKE_AUTH, 1L),
                    ImmutableList.of(Payload.of(PayloadType.SKF, fragmentBody))));

            awaitStat("ikeDropped", dropped + 1);
            final IkeMessage response = phone.auth("carol", "carol-test-key-0123456789abcdef",
                    UnaryOperator.identity());
            assertTrue(response.first(PayloadType.AUTH).isPresent(), "a real IKE_AUTH still works afterwards");
            phone.disconnect();
        }
    }

    /**
     * strongSwan CVE-2023-41913 overflowed a buffer on a KE payload of the wrong size. Espresso
     * checks the size for the group and creates no state.
     */
    @Test
    public void wrongSizeKeyExchangeCreatesNoStateTest() throws Exception {
        try (TestIkeInitiator scanner = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            final long dropped = stats().path("ikeDropped").asLong();
            final int halfOpen = stats().path("halfOpen").asInt();
            final IkeHeader header = new IkeHeader(Bytes.randomLong(), 0L, 0, 2, 0,
                    ExchangeType.IKE_SA_INIT.getValue(), IkeHeader.FLAG_INITIATOR, 0L, 0L);
            final SaPayload sa = new SaPayload(ImmutableList.of(new SaPayload.Proposal(1, SaPayload.PROTOCOL_IKE,
                    new byte[0], TestIkeInitiator.PROFILE_SUITE.transforms())));
            scanner.sendRaw(IkeMessage.encode(header, ImmutableList.of(
                    Payload.of(PayloadType.SA, sa.encode()),
                    Payload.of(PayloadType.KE, new KePayload(19, Bytes.random(10)).encode()),
                    Payload.of(PayloadType.NONCE, Bytes.random(32)))));

            awaitStat("ikeDropped", dropped + 1);
            assertEquals(halfOpen, stats().path("halfOpen").asInt());
        }
    }

    /**
     * The libreswan CVE-2016-5361 class: a cached response re-sent for any message with its
     * message ID, to whatever address that came from, bounces it at a forged address. Anyone can
     * run IKE_SA_INIT and get keys, but an encrypted message with message ID 0 must not bring back
     * the IKE_SA_INIT response.
     */
    @Test
    public void ikeSaInitResponseIsNotResentForAnEncryptedMessageTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.initOnly();
            final long dropped = stats().path("ikeDropped").asLong();
            final byte[] small = phone.encryptRequest(ExchangeType.INFORMATIONAL, 0L, ImmutableList.of());
            phone.setTimeout(SILENCE_MILLIS);
            assertThrows(IOException.class, () -> phone.exchange(small, natTraversalAddress_, true));
            assertThrows(IOException.class, () -> phone.exchangeFromElsewhere(small));
            awaitStat("ikeDropped", dropped + 2);
        }
    }

    /**
     * A retransmission is bitwise identical to the request (RFC 7296 2.1), and gets the same
     * response again, also from a new address (the client's NAT mapping changed). Another message
     * with that message ID, even one that authenticates, gets nothing: otherwise a client could
     * solicit a large response (a long COOKIE2 echoed back) with small forged messages.
     */
    @Test
    public void onlyAnExactRetransmissionGetsTheResponseAgainTest() throws Exception {
        try (TestIkeInitiator phone = connected(ALICE, ALICE_KEY)) {
            final long messageId = phone.getNextMessageId();
            final byte[] request = phone.encryptRequest(ExchangeType.INFORMATIONAL, ImmutableList.of(
                    Payload.of(PayloadType.NOTIFY, NotifyPayload.of(NotifyType.COOKIE2, Bytes.random(64)).encode())));
            final byte[] response = phone.exchange(request, natTraversalAddress_, true);
            assertArrayEquals(response, phone.exchange(request, natTraversalAddress_, true), "a retransmission");
            assertArrayEquals(response, phone.exchangeFromElsewhere(request), "a retransmission from a new address");

            final byte[] small = phone.encryptRequest(ExchangeType.INFORMATIONAL, messageId, ImmutableList.of());
            phone.setTimeout(SILENCE_MILLIS);
            assertThrows(IOException.class, () -> phone.exchange(small, natTraversalAddress_, true));
            assertThrows(IOException.class, () -> phone.exchangeFromElsewhere(small));

            phone.setTimeout(5_000);
            phone.informational(ImmutableList.of());
            phone.disconnect();
        }
    }

    /**
     * A KE payload that could never work (here all zeros) is refused before the responder does any
     * Diffie-Hellman work for it, with no answer. Once, a flood of them cost a key pair each yet,
     * never becoming half-open SAs, never brought on COOKIEs.
     */
    @Test
    public void ikeSaInitWithAnInvalidPublicValueIsDroppedTest() throws Exception {
        try (TestIkeInitiator scanner = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            final long dropped = stats().path("ikeDropped").asLong();
            final int halfOpen = stats().path("halfOpen").asInt();
            scanner.setTimeout(SILENCE_MILLIS);
            assertThrows(IOException.class, scanner::initWithInvalidPublicValue, "no answer");
            awaitStat("ikeDropped", dropped + 1);
            assertEquals(halfOpen, stats().path("halfOpen").asInt(), "no half-open SA");
        }
    }

    /**
     * A retransmitted IKE_SA_INIT gets the same response again, but at most ten times: past that,
     * copies are most likely sent from a forged address, to reflect the larger response at it.
     */
    @Test
    public void retransmittedIkeSaInitIsAnsweredAtMostTenTimesTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.initOnly();
            for (int i = 0; i < IkeSa.MAX_RETRANSMISSIONS_ANSWERED; i++) {
                assertArrayEquals(phone.getInitResponse(), phone.exchange(phone.getInitRequest(), ikeAddress_, false),
                        "retransmission " + (i + 1));
            }

            phone.setTimeout(SILENCE_MILLIS);
            assertThrows(IOException.class, () -> phone.exchange(phone.getInitRequest(), ikeAddress_, false));
        }
    }

    /**
     * The same for an encrypted request: ten exact copies are answered, then nothing, and the next
     * request is answered as usual.
     */
    @Test
    public void retransmittedRequestIsAnsweredAtMostTenTimesTest() throws Exception {
        try (TestIkeInitiator phone = connected(ALICE, ALICE_KEY)) {
            final byte[] request = phone.encryptRequest(ExchangeType.INFORMATIONAL, ImmutableList.of());
            final byte[] response = phone.exchange(request, natTraversalAddress_, true);
            for (int i = 0; i < IkeSa.MAX_RETRANSMISSIONS_ANSWERED; i++) {
                assertArrayEquals(response, phone.exchange(request, natTraversalAddress_, true),
                        "retransmission " + (i + 1));
            }

            phone.setTimeout(SILENCE_MILLIS);
            assertThrows(IOException.class, () -> phone.exchange(request, natTraversalAddress_, true));

            phone.setTimeout(5_000);
            phone.informational(ImmutableList.of());
            phone.disconnect();
        }
    }

    /**
     * Requests out of order for the SA's state (the class of strongSwan's IKEv2 state machine
     * issues): nothing but IKE_AUTH is answered before authentication.
     */
    @Test
    public void onlyIkeAuthIsAcceptedBeforeAuthenticationTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.initOnly();
            phone.setTimeout(SILENCE_MILLIS);
            assertThrows(IOException.class, () -> phone.rawRequest(ExchangeType.CREATE_CHILD_SA,
                    ImmutableList.of(Payload.of(PayloadType.NONCE, Bytes.random(32)))));
            phone.setTimeout(5_000);
            assertTrue(phone.auth("carol", "carol-test-key-0123456789abcdef", UnaryOperator.identity())
                    .first(PayloadType.AUTH)
                    .isPresent());

            // And IKE_AUTH is not accepted again once authenticated.
            phone.setTimeout(SILENCE_MILLIS);
            assertThrows(IOException.class, () -> phone.rawRequest(ExchangeType.IKE_AUTH, ImmutableList.of()));
        }
    }

    /* package */ static Payload cookie2(
            final byte[] cookie) {
        return Payload.of(PayloadType.NOTIFY, NotifyPayload.of(NotifyType.COOKIE2, cookie).encode());
    }

    // Helpers

    /* package */ TestIkeInitiator connected(
            final String identity,
            final String psk) throws IOException {
        final TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_);
        assertTrue(phone.connect(identity, psk).first(PayloadType.AUTH).isPresent());

        return phone;
    }

    /* package */ JsonNode stats() throws Exception {
        return getJson("/status").path("ike").path("stats");
    }

    /* package */ void awaitStat(
            final String name,
            final long atLeast) throws Exception {
        final long deadline = System.currentTimeMillis() + 5_000L;
        while (stats().path(name).asLong() < atLeast && System.currentTimeMillis() < deadline) {
            Thread.sleep(25L);
        }

        assertTrue(stats().path(name).asLong() >= atLeast, name + " never reached " + atLeast);
    }

    @Nullable
    /* package */ JsonNode findEstablished(
            final String identity) throws Exception {
        for (final JsonNode sa : getJson("/sas").path("sas")) {
            if (identity.equals(sa.path("identity").asText()) && "ESTABLISHED".equals(sa.path("state").asText())) {
                return sa;
            }
        }

        return null;
    }

    /* package */ static UnaryOperator<List<Payload>> replace(
            final int type,
            final byte[] body) {
        return payloads -> replaced(payloads, type, body);
    }

    /* package */ static List<Payload> replaced(
            final List<Payload> payloads,
            final int type,
            final byte[] body) {
        return payloads.stream()
                .map(p -> p.type() == type ? Payload.of(type, body) : p)
                .collect(ImmutableList.toImmutableList());
    }

    /* package */ static UnaryOperator<List<Payload>> without(
            final int notifyType) {
        return payloads -> withoutNotify(payloads, notifyType);
    }

    /* package */ static List<Payload> withoutNotify(
            final List<Payload> payloads,
            final int notifyType) {
        return payloads.stream()
                .filter(p -> p.type() != PayloadType.NOTIFY || NotifyPayload.parse(p.body()).type() != notifyType)
                .collect(ImmutableList.toImmutableList());
    }

    /**
     * A TS payload whose one IPv4 selector carries 1 byte addresses.
     */
    /* package */ static byte[] shortIpv4Selector() {
        return ByteBuffer.allocate(14)
                .put((byte) 1)
                .put(new byte[3])
                .put((byte) 7)
                .put((byte) 0)
                .putShort((short) 10)
                .putShort((short) 0)
                .putShort((short) 0xFFFF)
                .put((byte) 10)
                .put((byte) 10)
                .array();
    }

    /* package */ static byte[] espProposalWithSpi(
            final int spi) {
        return new SaPayload(ImmutableList.of(new SaPayload.Proposal(1, SaPayload.PROTOCOL_ESP, Ints.toByteArray(spi),
                TestIkeInitiator.PROFILE_CHILD_SUITE.transforms()))).encode();
    }

}
