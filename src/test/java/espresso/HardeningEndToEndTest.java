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
import com.google.common.collect.Lists;
import espresso.engine.crypto.Bytes;
import espresso.engine.ike.ExchangeType;
import espresso.engine.ike.IkeHeader;
import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.NotifyType;
import espresso.engine.ike.Payload;
import espresso.engine.ike.PayloadType;
import espresso.engine.ike.payload.AuthPayload;
import espresso.engine.ike.payload.DeletePayload;
import espresso.engine.ike.payload.KePayload;
import espresso.engine.ike.payload.NotifyPayload;
import espresso.engine.ike.payload.SaPayload;
import espresso.engine.ike.sa.IkeSa;
import espresso.engine.net.Ipv4;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.function.UnaryOperator;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Hostile and malformed input on the VPN side, modelled on recent IPsec CVEs. Each test feeds
 * the server what crashed, leaked or confused another implementation, and checks that Espresso
 * drops or rejects it, leaves no state behind, and keeps serving.
 */
public final class HardeningEndToEndTest extends AbstractEndToEndTest {

    private static final String ALICE = "alice";
    private static final String ALICE_KEY = "alice-test-key-0123456789abcdef";

    /**
     * Long enough for the server to answer on loopback, short enough to assert silence.
     */
    private static final int SILENCE_MILLIS = 500;

    public HardeningEndToEndTest() {
        super("espresso-test.conf");
    }

    /**
     * Libreswan CVE-2023-23009 crashed on traffic selectors with invalid parameters. In Espresso an
     * IPv4 selector with 1 byte "addresses" used to throw half way through IKE_AUTH: the SA was
     * already established and an address allocated, but no response went out. It must now be
     * rejected before anything changes, so a correct retry on the same SA still works.
     */
    @Test
    public void malformedTrafficSelectorChangesNothing() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            final int addressesBefore = stats().path("addressesInUse").asInt();
            phone.setTimeout(SILENCE_MILLIS);
            assertThrows(IOException.class, () -> phone.connect(ALICE, ALICE_KEY,
                    replace(PayloadType.TSI, shortIpv4Selector())), "a malformed IKE_AUTH gets no answer");

            assertNull(findEstablished(ALICE), "nothing was established");
            assertEquals(addressesBefore, stats().path("addressesInUse").asInt(), "no address leaked");

            // The SA is untouched: a correct IKE_AUTH on it (the same message ID) still works.
            phone.setTimeout(5_000);
            final IkeMessage response = phone.auth(ALICE, ALICE_KEY, UnaryOperator.identity());
            assertTrue(response.first(PayloadType.AUTH).isPresent());
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 1)).source());
            phone.disconnect();
        }
    }

    /**
     * Libreswan CVE-2023-38710 crashed on a REKEY_SA notify with an invalid SPI size.
     */
    @Test
    public void rekeyNotifyWithWrongSpiSizeIsRejected() throws Exception {
        try (TestIkeInitiator phone = connected("bob@example.com", "bob-test-key-0123456789abcdef")) {
            final IkeMessage response = phone.rawRequest(ExchangeType.CREATE_CHILD_SA, ImmutableList.of(
                    Payload.of(PayloadType.NOTIFY, new NotifyPayload(SaPayload.PROTOCOL_ESP, Bytes.random(8),
                    NotifyType.REKEY_SA, new byte[0]).encode()),
                    Payload.of(PayloadType.SA, espProposalWithSpi(0x12345)),
                    Payload.of(PayloadType.NONCE, Bytes.random(32))));

            assertTrue(response.findNotify(NotifyType.INVALID_SYNTAX).isPresent(), "got " + response.payloads());
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 1)).source(), "the tunnel is unaffected");
        }
    }

    /**
     * A Child SA already replaced by a rekey must not be rekeyed again (RFC 7296 2.25), the area
     * of strongSwan's rekey-collision bugs: the client gets CHILD_SA_NOT_FOUND.
     */
    @Test
    public void retiredChildSaCannotBeRekeyedAgain() throws Exception {
        try (TestIkeInitiator phone = connected("carol", "carol-test-key-0123456789abcdef")) {
            final int retired = phone.childInboundSpi();
            assertTrue(phone.rekeyChildKeepingOld().first(PayloadType.SA).isPresent());

            final IkeMessage again = phone.rekeyChild(retired);
            assertTrue(again.findNotify(NotifyType.CHILD_SA_NOT_FOUND).isPresent(), "got " + again.payloads());
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 1)).source());
        }
    }

    /**
     * Rekeying without ever deleting the old SAs cannot pile up Child SAs without bound.
     */
    @Test
    public void childSasPerIkeSaAreBounded() throws Exception {
        try (TestIkeInitiator phone = connected("dave", "dave-test-key-0123456789abcdef")) {
            int rekeys = 0;
            boolean refused = false;
            for (int i = 0; i < 10 && !refused; i++) {
                final IkeMessage response = phone.rekeyChildKeepingOld();
                if (response.findNotify(NotifyType.TEMPORARY_FAILURE).isPresent()) {
                    refused = true;
                } else {
                    assertTrue(response.first(PayloadType.SA).isPresent());
                    rekeys++;
                }
            }
            assertTrue(refused, "the server must eventually refuse more Child SAs");
            assertEquals(3, rekeys, "the first SA plus three replacements, then no more");
            assertTrue(findEstablished("dave").path("children").size() <= 4);
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 1)).source(), "the current tunnel still works");
        }
    }

    /**
     * One client connecting again and again (without INITIAL_CONTACT) cannot hold more than four
     * IKE SAs, or drain the address pool: the oldest are removed.
     */
    @Test
    public void ikeSasPerClientAreBounded() throws Exception {
        final List<TestIkeInitiator> phones = Lists.newArrayList();
        try {
            for (int i = 0; i < 6; i++) {
                final TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_);
                phones.add(phone);
                final IkeMessage response = phone.connect("erin", "erin-test-key-0123456789abcdef",
                        without(NotifyType.INITIAL_CONTACT));
                assertTrue(response.first(PayloadType.AUTH).isPresent());
            }

            long active = 0;
            for (final JsonNode sa : getJson("/sas").path("sas")) {
                if ("erin".equals(sa.path("identity").asText())) {
                    active++;
                }
            }
            assertEquals(4, active, "at most four IKE SAs per client");

            // The newest works; the oldest was removed, so its tunnel no longer answers.
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phones.get(5), 1)).source());
            phones.get(0).setTimeout(SILENCE_MILLIS);
            assertThrows(IOException.class, () -> ping(phones.get(0), 2));
        } finally {
            phones.forEach(TestIkeInitiator::close);
        }
    }

    /**
     * RFC 7296 2.1: the initiator's SPI is never zero.
     */
    @Test
    public void zeroInitiatorSpiCreatesNoState() throws Exception {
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
     * ESP SPI 0 is reserved, and on the NAT-T port it is the non-ESP marker: sending ESP with it
     * would make the client read our packets as IKE. Such a proposal gets no Child SA, and no
     * address is allocated for it.
     */
    @Test
    public void reservedEspSpiIsRefused() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            final int addressesBefore = stats().path("addressesInUse").asInt();
            final IkeMessage response = phone.connect("bob@example.com", "bob-test-key-0123456789abcdef",
                    replace(PayloadType.SA, espProposalWithSpi(0)));

            assertTrue(response.first(PayloadType.AUTH).isPresent(), "the IKE SA itself is fine");
            assertTrue(response.first(PayloadType.SA).isEmpty(), "but there is no Child SA");
            assertTrue(response.findNotify(NotifyType.NO_PROPOSAL_CHOSEN).isPresent());
            assertEquals(addressesBefore, stats().path("addressesInUse").asInt());
            phone.disconnect();
        }
    }

    /**
     * Libreswan CVE-2026-12413 crashed reassembling malformed IKE fragments. Espresso does not
     * offer fragmentation (RFC 7383), so an SKF payload is never reassembled: the message is
     * dropped, and the half-open SA is unaffected.
     */
    @Test
    public void ikeFragmentsAreNeverReassembled() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.initOnly();
            final long dropped = stats().path("ikeDropped").asLong();
            final byte[] fragmentBody = Bytes.concat(new byte[] {0, 1, 0, 2}, Bytes.random(80));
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
     * Libreswan CVE-2026-50722 crashed on certain signature AUTH payloads. Espresso only does PSK:
     * any other method, or garbage data, is an authentication failure; an AUTH payload too short
     * to parse is dropped without touching the SA.
     */
    @Test
    public void unexpectedAuthPayloadsAreRejected() throws Exception {
        final byte[] rsaGarbage = new AuthPayload(1, Bytes.random(2048)).encode();
        final byte[] emptyPsk = new AuthPayload(AuthPayload.SHARED_KEY, new byte[0]).encode();
        for (final byte[] auth : ImmutableList.of(rsaGarbage, emptyPsk)) {
            try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
                final IkeMessage response = phone.connect(ALICE, ALICE_KEY, replace(PayloadType.AUTH, auth));
                assertTrue(response.findNotify(NotifyType.AUTHENTICATION_FAILED).isPresent());
            }
        }
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.setTimeout(SILENCE_MILLIS);
            assertThrows(IOException.class, () -> phone.connect(ALICE, ALICE_KEY,
                    replace(PayloadType.AUTH, new byte[] {2, 0})));
            phone.setTimeout(5_000);
            assertTrue(phone.auth(ALICE, ALICE_KEY, UnaryOperator.identity()).first(PayloadType.AUTH).isPresent());
            phone.disconnect();
        }
    }

    /**
     * strongSwan CVE-2023-41913 overflowed a buffer on a KE payload of the wrong size. Espresso
     * checks the size for the group and creates no state.
     */
    @Test
    public void wrongSizeKeyExchangeCreatesNoState() throws Exception {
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
    public void ikeSaInitResponseIsNotResentForAnEncryptedMessage() throws Exception {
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
    public void onlyAnExactRetransmissionGetsTheResponseAgain() throws Exception {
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
    public void ikeSaInitWithAnInvalidPublicValueIsDropped() throws Exception {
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
    public void retransmittedIkeSaInitIsAnsweredAtMostTenTimes() throws Exception {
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
    public void retransmittedRequestIsAnsweredAtMostTenTimes() throws Exception {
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
     * ESP far larger than any client sends (here 8 KB, for a real SPI, which anyone who saw one of
     * the client's packets knows) is dropped before it is decrypted or queued for a crypto thread,
     * and the tunnel carries on.
     */
    @Test
    public void oversizedEspIsDroppedBeforeDecrypting() throws Exception {
        try (TestIkeInitiator phone = connected(ALICE, ALICE_KEY)) {
            final long malformed = stats().path("malformed").asLong();
            final long authFailures = stats().path("espAuthFailures").asLong();
            phone.sendEsp(phone.forgedEsp(8_192));
            awaitStat("malformed", malformed + 1);
            assertEquals(authFailures, stats().path("espAuthFailures").asLong(), "never decrypted");

            phone.sendEsp(phone.forgedEsp(2_048));
            awaitStat("espAuthFailures", authFailures + 1);
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 1)).source(), "the tunnel still works");
            phone.disconnect();
        }
    }

    /**
     * COOKIE2 is 8 to 64 bytes (RFC 4555 3.5) and echoed back; one outside that is refused as
     * INVALID_SYNTAX, so nothing big is echoed and cached, and the SA carries on.
     */
    @Test
    public void cookie2OutsideEightToSixtyFourBytesIsRefused() throws Exception {
        try (TestIkeInitiator phone = connected(ALICE, ALICE_KEY)) {
            for (final int length : new int[] {7, 65, 60_000}) {
                final IkeMessage response = phone.informational(ImmutableList.of(cookie2(Bytes.random(length))));
                assertTrue(response.findNotify(NotifyType.INVALID_SYNTAX).isPresent(), length + " bytes");
                assertTrue(response.findNotify(NotifyType.COOKIE2).isEmpty(), length + " bytes");
            }
            for (final int length : new int[] {8, 64}) {
                final byte[] cookie = Bytes.random(length);
                final IkeMessage response = phone.informational(ImmutableList.of(cookie2(cookie)));
                assertArrayEquals(cookie, response.findNotify(NotifyType.COOKIE2).orElseThrow().data(),
                        length + " bytes are echoed back");
            }
            phone.disconnect();
        }
    }

    /**
     * Every Delete is parsed before any is acted on: a good one followed by a malformed one is
     * dropped like any malformed request, and the Child SA the good one names stays.
     */
    @Test
    public void malformedDeleteAfterAGoodOneDeletesNothing() throws Exception {
        try (TestIkeInitiator phone = connected("erin", "erin-test-key-0123456789abcdef")) {
            final long dropped = stats().path("ikeDropped").asLong();
            final int spi = phone.childInboundSpi();
            final Payload good = Payload.of(PayloadType.DELETE,
                    new DeletePayload(SaPayload.PROTOCOL_ESP, ImmutableList.of(spi)).encode());
            // Two SPIs promised, one given.
            final Payload malformed = Payload.of(PayloadType.DELETE,
                    Bytes.concat(new byte[] {(byte) SaPayload.PROTOCOL_ESP, 4, 0, 2}, Bytes.intToBytes(spi)));
            phone.setTimeout(SILENCE_MILLIS);
            assertThrows(IOException.class, () -> phone.informational(ImmutableList.of(good, malformed)),
                    "a malformed INFORMATIONAL gets no answer");
            awaitStat("ikeDropped", dropped + 1);

            phone.setTimeout(5_000);
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 1)).source(), "the Child SA is still there");
        }
    }

    private static Payload cookie2(
            final byte[] cookie) {
        return Payload.of(PayloadType.NOTIFY, NotifyPayload.of(NotifyType.COOKIE2, cookie).encode());
    }

    /**
     * Requests out of order for the SA's state (the class of strongSwan's IKEv2 state machine
     * issues): nothing but IKE_AUTH is answered before authentication.
     */
    @Test
    public void onlyIkeAuthIsAcceptedBeforeAuthentication() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.initOnly();
            phone.setTimeout(SILENCE_MILLIS);
            assertThrows(IOException.class, () -> phone.rawRequest(ExchangeType.CREATE_CHILD_SA,
                    ImmutableList.of(Payload.of(PayloadType.NONCE, Bytes.random(32)))));
            phone.setTimeout(5_000);
            assertTrue(phone.auth("carol", "carol-test-key-0123456789abcdef", UnaryOperator.identity())
                    .first(PayloadType.AUTH).isPresent());

            // And IKE_AUTH is not accepted again once authenticated.
            phone.setTimeout(SILENCE_MILLIS);
            assertThrows(IOException.class, () -> phone.rawRequest(ExchangeType.IKE_AUTH, ImmutableList.of()));
        }
    }

    /**
     * Each IKE rekey leaves the old SA lingering for a minute. A client rekeying in a loop, and
     * never deleting the old ones, still holds at most four, and keeps working on the newest.
     */
    @Test
    public void rekeyedIkeSasDoNotPileUp() throws Exception {
        try (TestIkeInitiator phone = connected(ALICE, ALICE_KEY)) {
            for (int i = 0; i < 10; i++) {
                assertTrue(phone.rekeyIke().first(PayloadType.SA).isPresent(), "rekey " + i);
            }
            int held = 0;
            for (final JsonNode sa : getJson("/sas").path("sas")) {
                if (ALICE.equals(sa.path("identity").asText())) {
                    held++;
                }
            }
            assertTrue(held <= 4, ALICE + " holds " + held + " IKE SAs");
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 1)).source());
            phone.disconnect();
        }
    }

    // Helpers

    private TestIkeInitiator connected(
            final String identity,
            final String psk) throws IOException {
        final TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_);
        assertTrue(phone.connect(identity, psk).first(PayloadType.AUTH).isPresent());
        return phone;
    }

    private JsonNode stats() throws Exception {
        return getJson("/status").path("ike").path("stats");
    }

    private void awaitStat(
            final String name,
            final long atLeast) throws Exception {
        final long deadline = System.currentTimeMillis() + 5_000L;
        while (stats().path(name).asLong() < atLeast && System.currentTimeMillis() < deadline) {
            Thread.sleep(25L);
        }
        assertTrue(stats().path(name).asLong() >= atLeast, name + " never reached " + atLeast);
    }

    private JsonNode findEstablished(
            final String identity) throws Exception {
        for (final JsonNode sa : getJson("/sas").path("sas")) {
            if (identity.equals(sa.path("identity").asText()) && "ESTABLISHED".equals(sa.path("state").asText())) {
                return sa;
            }
        }
        return null;
    }

    private static UnaryOperator<List<Payload>> replace(
            final int type,
            final byte[] body) {
        return payloads -> replaced(payloads, type, body);
    }

    private static List<Payload> replaced(
            final List<Payload> payloads,
            final int type,
            final byte[] body) {
        return payloads.stream()
                .map(p -> p.type() == type ? Payload.of(type, body) : p)
                .collect(ImmutableList.toImmutableList());
    }

    private static UnaryOperator<List<Payload>> without(
            final int notifyType) {
        return payloads -> withoutNotify(payloads, notifyType);
    }

    private static List<Payload> withoutNotify(
            final List<Payload> payloads,
            final int notifyType) {
        return payloads.stream()
                .filter(p -> p.type() != PayloadType.NOTIFY || NotifyPayload.parse(p.body()).type() != notifyType)
                .collect(ImmutableList.toImmutableList());
    }

    /**
     * A TS payload whose one IPv4 selector carries 1 byte addresses.
     */
    private static byte[] shortIpv4Selector() {
        return ByteBuffer.allocate(14)
                .put((byte) 1).put(new byte[3])
                .put((byte) 7).put((byte) 0).putShort((short) 10).putShort((short) 0).putShort((short) 0xFFFF)
                .put((byte) 10).put((byte) 10)
                .array();
    }

    private static byte[] espProposalWithSpi(
            final int spi) {
        return new SaPayload(ImmutableList.of(new SaPayload.Proposal(1, SaPayload.PROTOCOL_ESP, Bytes.intToBytes(spi),
                TestIkeInitiator.PROFILE_CHILD_SUITE.transforms()))).encode();
    }

}
