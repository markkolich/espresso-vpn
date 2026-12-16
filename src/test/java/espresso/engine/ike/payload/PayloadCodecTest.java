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

package espresso.engine.ike.payload;

import com.google.common.collect.ImmutableList;
import espresso.engine.crypto.Bytes;
import espresso.engine.crypto.EncryptionAlgorithm;
import espresso.engine.crypto.IntegrityAlgorithm;
import espresso.engine.crypto.PacketCipher;
import espresso.engine.ike.IkeHeader;
import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.IkeParseException;
import espresso.engine.ike.Payload;
import espresso.engine.ike.PayloadType;
import espresso.engine.ike.payload.SaPayload.Proposal;
import espresso.engine.ike.payload.SaPayload.Transform;
import espresso.engine.ike.payload.TsPayload.TrafficSelector;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class PayloadCodecTest {

    private static final List<Transform> GCM_TRANSFORMS = ImmutableList.of(
            Transform.withKeyLength(SaPayload.TRANSFORM_ENCR, 20, 256),
            Transform.of(SaPayload.TRANSFORM_PRF, 5),
            Transform.of(SaPayload.TRANSFORM_DH, 19));

    private static final List<Transform> CBC_TRANSFORMS = ImmutableList.of(
            Transform.withKeyLength(SaPayload.TRANSFORM_ENCR, 12, 256),
            Transform.of(SaPayload.TRANSFORM_PRF, 5),
            Transform.of(SaPayload.TRANSFORM_INTEG, 12),
            Transform.of(SaPayload.TRANSFORM_DH, 14));

    private static final SaPayload IOS_LIKE_SA = new SaPayload(ImmutableList.of(
            new Proposal(1, SaPayload.PROTOCOL_IKE, new byte[0], GCM_TRANSFORMS),
            new Proposal(2, SaPayload.PROTOCOL_IKE, new byte[0], CBC_TRANSFORMS)));

    @Test
    public void saRoundTripsTest() {
        final byte[] encoded = IOS_LIKE_SA.encode();
        final SaPayload decoded = SaPayload.parse(encoded);

        assertEquals(2, decoded.proposals().size());
        assertEquals(256, decoded.proposals().get(0).transforms().get(0).keyLength());
        assertEquals(-1, decoded.proposals().get(0).transforms().get(1).keyLength());
        assertArrayEquals(encoded, decoded.encode());
    }

    @Test
    public void saRejectsTruncationTest() {
        final byte[] encoded = IOS_LIKE_SA.encode();
        for (int length = 0; length < encoded.length; length++) {
            final byte[] truncated = Bytes.slice(encoded, 0, length);
            assertThrows(IkeParseException.class, () -> SaPayload.parse(truncated), "length " + length);
        }
    }

    @Test
    public void saMarksUnknownAttributesTest() {
        // Proposal with one ENCR transform carrying an unknown TV attribute (type 99).
        final byte[] body = ByteBuffer.allocate(20)
                .put((byte) 0)
                .put((byte) 0)
                .putShort((short) 20)
                .put((byte) 1)
                .put((byte) 1)
                .put((byte) 0)
                .put((byte) 1)
                .put((byte) 0)
                .put((byte) 0)
                .putShort((short) 12)
                .put((byte) 1)
                .put((byte) 0)
                .putShort((short) 20)
                .putShort((short) (0x8000 | 99))
                .putShort((short) 1)
                .array();

        assertTrue(SaPayload.parse(body).proposals().get(0).transforms().get(0).unknownAttributes());
    }

    @Test
    public void trafficSelectorsRoundTripTest() {
        final TsPayload ts = new TsPayload(ImmutableList.of(TrafficSelector.ipv4(0, -1),
                TrafficSelector.ipv4(0x0A4D0002, 0x0A4D0002)));
        final TsPayload decoded = TsPayload.parse(ts.encode());

        assertTrue(decoded.selectors().get(0).containsIpv4(0xC0A80101));
        assertTrue(decoded.selectors().get(1).containsIpv4(0x0A4D0002));
        assertArrayEquals(ts.encode(), decoded.encode());
    }

    /**
     * The regression test for the IKE_AUTH half-update: an IPv4 selector must carry 4 byte
     * addresses, an IPv6 one 16 (cf. Libreswan CVE-2023-23009).
     */
    @Test
    public void trafficSelectorsWithWrongAddressSizesAreRejectedTest() {
        final byte[] shortIpv4 = ByteBuffer.allocate(14)
                .put((byte) 1)
                .put(new byte[3])
                .put((byte) TsPayload.TS_IPV4_ADDR_RANGE)
                .put((byte) 0)
                .putShort((short) 10)
                .putShort((short) 0)
                .putShort((short) 0xFFFF)
                .put((byte) 10)
                .put((byte) 10)
                .array();
        final byte[] shortIpv6 = ByteBuffer.allocate(20)
                .put((byte) 1)
                .put(new byte[3])
                .put((byte) TsPayload.TS_IPV6_ADDR_RANGE)
                .put((byte) 0)
                .putShort((short) 16)
                .putShort((short) 0)
                .putShort((short) 0xFFFF)
                .putInt(0)
                .putInt(-1)
                .array();

        assertThrows(IkeParseException.class, () -> TsPayload.parse(shortIpv4));
        assertThrows(IkeParseException.class, () -> TsPayload.parse(shortIpv6));
    }

    @Test
    public void configurationRoundTripsTest() {
        final CpPayload cp = new CpPayload(CpPayload.CFG_REQUEST, ImmutableList.of(
                new CpPayload.Attribute(CpPayload.INTERNAL_IP4_ADDRESS, new byte[0]),
                new CpPayload.Attribute(CpPayload.INTERNAL_IP4_DNS, new byte[0])));
        final CpPayload decoded = CpPayload.parse(cp.encode());

        assertTrue(decoded.requests(CpPayload.INTERNAL_IP4_ADDRESS));
        assertArrayEquals(cp.encode(), decoded.encode());
    }

    @Test
    public void deleteRoundTripsTest() {
        final DeletePayload delete = new DeletePayload(SaPayload.PROTOCOL_ESP, ImmutableList.of(0x1234, 0xCAFEBABE));

        assertEquals(delete.spis(), DeletePayload.parse(delete.encode()).spis());
    }

    @Test
    public void encryptedMessageRoundTripsTest() {
        final byte[] key = Bytes.random(EncryptionAlgorithm.AES_GCM_16.keyMaterialLength(256));
        final PacketCipher cipher = PacketCipher.create(EncryptionAlgorithm.AES_GCM_16, 256, key,
                IntegrityAlgorithm.NONE, new byte[0]);
        final IkeHeader header = new IkeHeader(1L, 2L, 0, 2, 0, 35, IkeHeader.FLAG_INITIATOR, 1L, 0L);
        final List<Payload> payloads = ImmutableList.of(
                Payload.of(PayloadType.IDI, IdPayload.forIdentity("iphone").encode()),
                Payload.of(PayloadType.NOTIFY, NotifyPayload.of(16384).encode()));

        final byte[] encoded = IkeMessage.encodeEncrypted(header, payloads, cipher);
        final IkeMessage decoded = IkeMessage.parse(encoded).decrypt(cipher);

        assertEquals(35, decoded.header().exchangeType());
        assertEquals(encoded.length, decoded.header().length());
        final Payload idi = decoded.first(PayloadType.IDI).orElseThrow();
        assertEquals("iphone", IdPayload.parse(idi.body()).identity());
        assertTrue(decoded.findNotify(16384).isPresent());
    }

    @Test
    public void chainRejectsLengthOverrunTest() {
        final IkeHeader header = new IkeHeader(1L, 0L, 0, 2, 0, 34, IkeHeader.FLAG_INITIATOR, 0L, 0L);
        final byte[] encoded = IkeMessage.encode(header, ImmutableList.of(Payload.of(PayloadType.NONCE, new byte[16])));
        // Claim the nonce payload is 4 bytes longer than it is.
        encoded[IkeHeader.LENGTH + 3] += 4;

        assertThrows(IkeParseException.class, () -> IkeMessage.parse(encoded));
    }

}
