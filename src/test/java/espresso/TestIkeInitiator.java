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

import com.google.common.collect.ImmutableList;
import espresso.engine.crypto.Bytes;
import espresso.engine.crypto.EncryptionAlgorithm;
import espresso.engine.crypto.IntegrityAlgorithm;
import espresso.engine.crypto.KeyExchange;
import espresso.engine.crypto.PacketCipher;
import espresso.engine.crypto.PrfAlgorithm;
import espresso.engine.ike.ExchangeType;
import espresso.engine.ike.IkeHeader;
import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.NotifyType;
import espresso.engine.ike.Payload;
import espresso.engine.ike.PayloadType;
import espresso.engine.ike.payload.KePayload;
import espresso.engine.ike.payload.NotifyPayload;
import espresso.engine.ike.sa.ChildSuite;
import espresso.engine.ike.sa.IkeSuite;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.function.UnaryOperator;

/**
 * A minimal IKEv2 initiator and ESP endpoint, enough to stand in for an iPhone in tests: it
 * offers the suite Espresso's profiles pin (AES-256-GCM, PRF SHA2-256, ECP-256), authenticates
 * with a pre-shared key, and then sends and receives IPv4 packets through the tunnel.
 *
 * <p>It is built from Espresso's own codec and crypto, so it cannot catch a mistake both sides
 * share; interop against strongSwan and iOS covers that.
 */
final class TestIkeInitiator extends AbstractTestIkeInitiator {

    /**
     * What Espresso's profiles pin.
     */
    /* package */ static final IkeSuite PROFILE_SUITE = new IkeSuite(EncryptionAlgorithm.AES_GCM_16, 256,
            IntegrityAlgorithm.NONE, PrfAlgorithm.HMAC_SHA2_256, KeyExchange.ECP_256);
    /* package */ static final ChildSuite PROFILE_CHILD_SUITE = new ChildSuite(EncryptionAlgorithm.AES_GCM_16, 256,
            IntegrityAlgorithm.NONE, 0);

    /**
     * What iOS proposes first when its VPN is configured by hand in Settings (strongSwan's iOS
     * interop notes): AES-CBC-256, HMAC-SHA2-256, MODP-2048, and MODP-2048 PFS on rekey.
     */
    /* package */ static final IkeSuite IOS_MANUAL_SUITE = new IkeSuite(EncryptionAlgorithm.AES_CBC, 256,
            IntegrityAlgorithm.HMAC_SHA2_256_128, PrfAlgorithm.HMAC_SHA2_256, KeyExchange.MODP_2048);
    /* package */ static final ChildSuite IOS_MANUAL_CHILD_SUITE = new ChildSuite(EncryptionAlgorithm.AES_CBC, 256,
            IntegrityAlgorithm.HMAC_SHA2_256_128, 0);

    /**
     * ChaCha20-Poly1305 (RFC 7634) for both SAs, as a profile with
     * {@code espresso.profile.encryption = "ChaCha20Poly1305"} asks for.
     */
    /* package */ static final IkeSuite CHACHA_SUITE = new IkeSuite(EncryptionAlgorithm.CHACHA20_POLY1305, 256,
            IntegrityAlgorithm.NONE, PrfAlgorithm.HMAC_SHA2_256, KeyExchange.ECP_256);
    /* package */ static final ChildSuite CHACHA_CHILD_SUITE = new ChildSuite(EncryptionAlgorithm.CHACHA20_POLY1305,
            256, IntegrityAlgorithm.NONE, 0);

    /* package */ TestIkeInitiator(
            final InetSocketAddress ikeAddress,
            final InetSocketAddress natTraversalAddress) throws IOException {
        this(ikeAddress, natTraversalAddress, PROFILE_SUITE, PROFILE_CHILD_SUITE);
    }

    /* package */ TestIkeInitiator(
            final InetSocketAddress ikeAddress,
            final InetSocketAddress natTraversalAddress,
            final IkeSuite suite,
            final ChildSuite childSuite) throws IOException {
        super(ikeAddress, natTraversalAddress, suite, childSuite);
    }

    /**
     * Offers a post-quantum preshared key: USE_PPK in IKE_SA_INIT and, if the server agrees,
     * PPK_IDENTITY ({@code PPK_ID_FIXED} and {@code ppkId}; none if null) in IKE_AUTH, plus
     * NO_PPK_AUTH if {@code noPpkAuth}.
     */
    /* package */ TestIkeInitiator withPpk(
            final String ppkId,
            final byte[] ppk,
            final boolean noPpkAuth) {
        setPpk(ppkId, ppk, noPpkAuth);

        return this;
    }

    /**
     * MOBIKE (RFC 4555 3.5): tells the server this SA now lives at our current address.
     *
     * <p>Returns the server's response, which must carry NAT detection payloads.
     */
    /* package */ IkeMessage updateSaAddresses(
            final byte[] cookie2) throws IOException {
        return request(ExchangeType.INFORMATIONAL, ImmutableList.of(
                notify(NotifyPayload.of(NotifyType.UPDATE_SA_ADDRESSES)),
                notify(NotifyPayload.of(NotifyType.NAT_DETECTION_SOURCE_IP, Bytes.random(20))),
                notify(NotifyPayload.of(NotifyType.NAT_DETECTION_DESTINATION_IP, Bytes.random(20))),
                notify(NotifyPayload.of(NotifyType.COOKIE2, cookie2))));
    }

    /**
     * Sends one IKE_SA_INIT whose KE payload is all zeros (degenerate in every group: 0 for MODP,
     * a small-order point for Curve25519, off the curve for ECP), and waits for any answer.
     *
     * @throws IOException if none comes within the timeout
     */
    /* package */ byte[] initWithInvalidPublicValue() throws IOException {
        final IkeSuite suite = getSuite();
        final KeyExchange keyExchange = KeyExchange.generate(suite.dhGroup());
        final byte[] proposal = ikeProposal(suite).encode();
        final List<Payload> payloads = ImmutableList.of(
                Payload.of(PayloadType.SA, proposal),
                Payload.of(PayloadType.KE, new KePayload(suite.dhGroup(),
                        new byte[keyExchange.getPublicValue().length]).encode()),
                Payload.of(PayloadType.NONCE, Bytes.random(32)));
        setInitiatorSpi(Bytes.randomLong());

        return exchange(IkeMessage.encode(requestHeader(ExchangeType.IKE_SA_INIT, 0L, 0L), payloads), getIkeAddress(),
                false);
    }

    /**
     * Sends one IKE_SA_INIT, valid but for an empty Notify payload, without waiting for an answer,
     * as a spoofed source would.
     */
    /* package */ void sendInitWithMalformedNotify() throws IOException {
        setInitiatorSpi(Bytes.randomLong());
        final IkeSuite suite = getSuite();
        final KeyExchange keyExchange = KeyExchange.generate(suite.dhGroup());
        final byte[] proposal = ikeProposal(suite).encode();
        final List<Payload> payloads = ImmutableList.of(
                Payload.of(PayloadType.SA, proposal),
                Payload.of(PayloadType.KE, new KePayload(suite.dhGroup(), keyExchange.getPublicValue()).encode()),
                Payload.of(PayloadType.NONCE, Bytes.random(32)),
                Payload.of(PayloadType.NOTIFY, new byte[0]));
        sendRaw(IkeMessage.encode(requestHeader(ExchangeType.IKE_SA_INIT, 0L, 0L), payloads));
    }

    /**
     * Sends IKE_SA_INIT with {@code cookie} as its first payload, e.g. a forged one.
     */
    /* package */ IkeMessage initWithCookie(
            final byte[] cookie) throws IOException {
        setInitiatorSpi(Bytes.randomLong());
        final IkeSuite suite = getSuite();
        final KeyExchange keyExchange = KeyExchange.generate(suite.dhGroup());
        final byte[] proposal = ikeProposal(suite).encode();
        final List<Payload> payloads = ImmutableList.of(
                notify(NotifyPayload.of(NotifyType.COOKIE, cookie)),
                Payload.of(PayloadType.SA, proposal),
                Payload.of(PayloadType.KE, new KePayload(suite.dhGroup(), keyExchange.getPublicValue()).encode()),
                Payload.of(PayloadType.NONCE, Bytes.random(32)));

        return IkeMessage.parse(exchange(IkeMessage.encode(requestHeader(ExchangeType.IKE_SA_INIT, 0L, 0L), payloads),
                getIkeAddress(), false)).plain();
    }

    /**
     * An IKE header for this SA, for hand-built messages.
     */
    /* package */ IkeHeader header(
            final ExchangeType exchange,
            final long messageId) {
        return requestHeader(exchange, getResponderSpi(), messageId);
    }

    /**
     * Runs IKE_SA_INIT and IKE_AUTH.
     *
     * <p>Returns the IKE_AUTH response, decrypted.
     */
    /* package */ IkeMessage connect(
            final String identity,
            final String psk) throws IOException {
        return connect(identity, psk, true);
    }

    /**
     * Runs IKE_SA_INIT and IKE_AUTH; without {@code includeAuth} the IKE_AUTH request has no
     * AUTH payload, which is how a client asks for EAP.
     */
    /* package */ IkeMessage connect(
            final String identity,
            final String psk,
            final boolean includeAuth) throws IOException {
        return connect(identity, psk, payloads -> includeAuth ? payloads : payloads.stream()
                .filter(p -> p.type() != PayloadType.AUTH)
                .collect(ImmutableList.toImmutableList()));
    }

    /**
     * Runs IKE_SA_INIT, then IKE_AUTH with its payloads passed through {@code edit} first, e.g.
     * to send malformed ones.
     */
    /* package */ IkeMessage connect(
            final String identity,
            final String psk,
            final UnaryOperator<List<Payload>> edit) throws IOException {
        final IkeMessage init = init(true);
        if (init.first(PayloadType.KE).isEmpty()) {
            throw new IOException("IKE_SA_INIT failed: " + init.notifies());
        }

        return auth(identity, psk, edit);
    }

    /**
     * Encrypts a request on this IKE SA with the next message ID, without sending it.
     */
    /* package */ byte[] encryptRequest(
            final ExchangeType exchange,
            final List<Payload> payloads) {
        return encryptRequest(exchange, takeMessageId(), payloads);
    }

    /**
     * Encrypts a request on this IKE SA with any message ID, without sending it.
     */
    /* package */ byte[] encryptRequest(
            final ExchangeType exchange,
            final long messageId,
            final List<Payload> payloads) {
        final PacketCipher inbound = getKeys().inbound();
        return IkeMessage.encodeEncrypted(requestHeader(exchange, getResponderSpi(), messageId), payloads, inbound);
    }

    /**
     * Sends any request on the established IKE SA and returns the decrypted response.
     */
    /* package */ IkeMessage rawRequest(
            final ExchangeType exchange,
            final List<Payload> payloads) throws IOException {
        return request(exchange, payloads);
    }

    /**
     * Sends a liveness check (an empty INFORMATIONAL) on this IKE SA but addressed to responder
     * SPI {@code spiR}, as if the server had forgotten the SA, and returns the raw response.
     */
    /* package */ byte[] livenessCheckTo(
            final long spiR) throws IOException {
        final PacketCipher inbound = getKeys().inbound();
        final byte[] request = IkeMessage.encodeEncrypted(requestHeader(ExchangeType.INFORMATIONAL, spiR,
                getNextMessageId()), ImmutableList.of(), inbound);

        return exchange(request, getNatTraversalAddress(), true);
    }

}
