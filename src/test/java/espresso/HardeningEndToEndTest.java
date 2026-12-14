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
import com.google.common.primitives.Ints;
import espresso.engine.crypto.Bytes;
import espresso.engine.ike.ExchangeType;
import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.NotifyType;
import espresso.engine.ike.Payload;
import espresso.engine.ike.PayloadType;
import espresso.engine.ike.payload.AuthPayload;
import espresso.engine.ike.payload.DeletePayload;
import espresso.engine.ike.payload.NotifyPayload;
import espresso.engine.ike.payload.SaPayload;
import espresso.engine.net.Ipv4;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.List;
import java.util.function.UnaryOperator;

import static com.google.common.primitives.Bytes.concat;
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
public final class HardeningEndToEndTest extends AbstractHardeningEndToEndTest {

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
    public void malformedTrafficSelectorChangesNothingTest() throws Exception {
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
    public void rekeyNotifyWithWrongSpiSizeIsRejectedTest() throws Exception {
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
    public void retiredChildSaCannotBeRekeyedAgainTest() throws Exception {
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
    public void childSasPerIkeSaAreBoundedTest() throws Exception {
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
    public void ikeSasPerClientAreBoundedTest() throws Exception {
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
     * ESP SPI 0 is reserved, and on the NAT-T port it is the non-ESP marker: sending ESP with it
     * would make the client read our packets as IKE. Such a proposal gets no Child SA, and no
     * address is allocated for it.
     */
    @Test
    public void reservedEspSpiIsRefusedTest() throws Exception {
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
     * Libreswan CVE-2026-50722 crashed on certain signature AUTH payloads. Espresso only does PSK:
     * any other method, or garbage data, is an authentication failure; an AUTH payload too short
     * to parse is dropped without touching the SA.
     */
    @Test
    public void unexpectedAuthPayloadsAreRejectedTest() throws Exception {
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
     * ESP far larger than any client sends (here 8 KB, for a real SPI, which anyone who saw one of
     * the client's packets knows) is dropped before it is decrypted or queued for a crypto thread,
     * and the tunnel carries on.
     */
    @Test
    public void oversizedEspIsDroppedBeforeDecryptingTest() throws Exception {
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
    public void cookie2OutsideEightToSixtyFourBytesIsRefusedTest() throws Exception {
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
    public void malformedDeleteAfterAGoodOneDeletesNothingTest() throws Exception {
        try (TestIkeInitiator phone = connected("erin", "erin-test-key-0123456789abcdef")) {
            final long dropped = stats().path("ikeDropped").asLong();
            final int spi = phone.childInboundSpi();
            final Payload good = Payload.of(PayloadType.DELETE,
                    new DeletePayload(SaPayload.PROTOCOL_ESP, ImmutableList.of(spi)).encode());
            // Two SPIs promised, one given.
            final Payload malformed = Payload.of(PayloadType.DELETE,
                    concat(new byte[] {(byte) SaPayload.PROTOCOL_ESP, 4, 0, 2}, Ints.toByteArray(spi)));
            phone.setTimeout(SILENCE_MILLIS);
            assertThrows(IOException.class, () -> phone.informational(ImmutableList.of(good, malformed)),
                    "a malformed INFORMATIONAL gets no answer");
            awaitStat("ikeDropped", dropped + 1);

            phone.setTimeout(5_000);
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 1)).source(), "the Child SA is still there");
        }
    }

    /**
     * Each IKE rekey leaves the old SA lingering for a minute. A client rekeying in a loop, and
     * never deleting the old ones, still holds at most four, and keeps working on the newest.
     */
    @Test
    public void rekeyedIkeSasDoNotPileUpTest() throws Exception {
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

}
