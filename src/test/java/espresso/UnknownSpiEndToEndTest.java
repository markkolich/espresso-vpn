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

import com.google.common.collect.ImmutableMap;
import espresso.engine.ike.ExchangeType;
import espresso.engine.ike.IkeHeader;
import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.NotifyType;
import espresso.engine.ike.payload.NotifyPayload;
import espresso.engine.ike.payload.SaPayload;
import espresso.engine.net.Ipv4;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * After a restart Espresso has forgotten every SA, but connected clients still send liveness
 * checks and ESP on them. It answers with unprotected INVALID_IKE_SPI and INVALID_SPI hints
 * (RFC 7296 2.21.4 and 1.5), rate limited, so a client can notice and connect again.
 */
public final class UnknownSpiEndToEndTest extends AbstractEndToEndTest {

    private static final int SILENCE_MILLIS = 300;
    private static final int UNKNOWN_SPI = 0x7E57_0001;

    public UnknownSpiEndToEndTest() {
        super("espresso-test.conf");
    }

    @Override
    protected Map<String, String> systemProperties() {
        return ImmutableMap.of();
    }

    @Test
    public void answersALivenessCheckOnAForgottenIkeSaTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("alice", "alice-test-key-0123456789abcdef");
            final long notifies = stat("unknownSpiNotifies");

            final long forgotten = 0x0123_4567_89AB_CDEFL;
            final long messageId = phone.getNextMessageId();
            final IkeMessage.Received response = IkeMessage.parse(phone.livenessCheckTo(forgotten));
            final IkeHeader header = response.header();
            assertTrue(header.isResponse());
            assertFalse(header.isInitiator());
            assertEquals(phone.getInitiatorSpi(), header.initiatorSpi());
            assertEquals(forgotten, header.responderSpi());
            assertEquals(ExchangeType.INFORMATIONAL.getValue(), header.exchangeType());
            assertEquals(messageId, header.messageId());
            assertFalse(response.isEncrypted());
            assertTrue(response.plain().findNotify(NotifyType.INVALID_IKE_SPI).isPresent());
            assertEquals(notifies + 1, stat("unknownSpiNotifies"));

            // Anyone can solicit one, so another within a second gets nothing.
            phone.setTimeout(SILENCE_MILLIS);
            assertThrows(IOException.class, () -> phone.livenessCheckTo(forgotten));
            assertEquals(notifies + 1, stat("unknownSpiNotifies"));

            // The real SA is untouched.
            phone.setTimeout(5_000);
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 1)).source());
        }
    }

    @Test
    public void hintsAtAForgottenChildSaTest() throws Exception {
        try (TestIkeInitiator stranger = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            final long notifies = stat("unknownSpiNotifies");
            stranger.sendEsp(esp(UNKNOWN_SPI, 64));
            final IkeMessage.Received hint = IkeMessage.parse(stranger.receiveIke());
            assertTrue(hint.header().isInitiator());
            assertFalse(hint.header().isResponse());
            assertEquals(ExchangeType.INFORMATIONAL.getValue(), hint.header().exchangeType());
            final NotifyPayload invalidSpi = hint.plain().findNotify(NotifyType.INVALID_SPI).orElseThrow();

            assertEquals(SaPayload.PROTOCOL_ESP, invalidSpi.protocolId());
            assertArrayEquals(ByteBuffer.allocate(4).putInt(UNKNOWN_SPI).array(), invalidSpi.spi());
            assertEquals(notifies + 1, stat("unknownSpiNotifies"));
        }
    }

    @Test
    public void staysQuietWhereItWouldAmplifyOrTheClientIsConnectedTest() throws Exception {
        // A tiny packet would get a larger hint back: nothing.
        try (TestIkeInitiator stranger = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            stranger.setTimeout(SILENCE_MILLIS);
            stranger.sendEsp(esp(UNKNOWN_SPI, 8));
            assertThrows(IOException.class, stranger::receiveIke);
        }

        // A connected client's stray ESP (say, for a Child SA it just rekeyed away) is expected.
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("bob@example.com", "bob-test-key-0123456789abcdef");
            phone.setTimeout(SILENCE_MILLIS);
            phone.sendEsp(esp(UNKNOWN_SPI, 64));
            assertThrows(IOException.class, phone::receiveIke);
        }
    }

    /**
     * An ESP-shaped datagram: SPI, sequence number, then {@code body} bytes of junk.
     */
    private static byte[] esp(
            final int spi,
            final int body) {
        return ByteBuffer.allocate(8 + body).putInt(spi).putInt(1).array();
    }

    private long stat(
            final String name) throws Exception {
        return getJson("/status").path("ike").path("stats").path(name).asLong();
    }

}
