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
import com.google.common.collect.Lists;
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
import espresso.engine.ike.payload.AuthPayload;
import espresso.engine.ike.payload.CpPayload;
import espresso.engine.ike.payload.DeletePayload;
import espresso.engine.ike.payload.IdPayload;
import espresso.engine.ike.payload.KePayload;
import espresso.engine.ike.payload.NotifyPayload;
import espresso.engine.ike.payload.SaPayload;
import espresso.engine.ike.payload.SaPayload.Proposal;
import espresso.engine.ike.payload.TsPayload;
import espresso.engine.ike.sa.ChildSa;
import espresso.engine.ike.sa.ChildSuite;
import espresso.engine.ike.sa.IkeKeys;
import espresso.engine.ike.sa.IkeSuite;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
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
final class TestIkeInitiator implements AutoCloseable {

    private static final byte[] KEY_PAD = "Key Pad for IKEv2".getBytes(StandardCharsets.US_ASCII);
    private static final int TIMEOUT_MILLIS = 5_000;
    private static final int MARKER = 4;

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

    private final IkeSuite suite_;
    private final ChildSuite childSuite_;

    private DatagramSocket socket_;
    private final InetSocketAddress ikeAddress_;
    private final InetSocketAddress natTraversalAddress_;

    private long spiI_;
    private long spiR_;
    private KeyExchange keyExchange_;
    private byte[] nonceI_;
    private byte[] nonceR_;
    private byte[] initRequest_;
    private byte[] initResponse_;
    private boolean cookieChallenged_;
    private IkeKeys keys_;
    private long nextMessageId_;
    private ChildSa child_;
    private int virtualIp_;
    private int dnsServer_;

    // A post-quantum preshared key to offer (RFC 8784), and how the exchange went.
    private byte[] ppk_;
    private String ppkId_;
    private boolean noPpkAuth_;
    private boolean ppkAgreed_;
    private boolean ppkUsed_;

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
        suite_ = suite;
        childSuite_ = childSuite;
        socket_ = new DatagramSocket(new InetSocketAddress("127.0.0.1", 0));
        socket_.setSoTimeout(TIMEOUT_MILLIS);
        ikeAddress_ = ikeAddress;
        natTraversalAddress_ = natTraversalAddress;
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
        ppkId_ = ppkId;
        ppk_ = ppk;
        noPpkAuth_ = noPpkAuth;
        return this;
    }

    /**
     * Whether the server answered USE_PPK in IKE_SA_INIT.
     */
    /* package */ boolean wasPpkAgreed() {
        return ppkAgreed_;
    }

    /**
     * Whether the server confirmed the PPK (an empty PPK_IDENTITY) in IKE_AUTH.
     */
    /* package */ boolean wasPpkUsed() {
        return ppkUsed_;
    }

    /* package */ int getLocalPort() {
        return socket_.getLocalPort();
    }

    /* package */ void setTimeout(
            final int timeoutMillis) throws IOException {
        socket_.setSoTimeout(timeoutMillis);
    }

    /**
     * Moves to a new local port, as a phone does when it switches networks (or a NAT rebinds):
     * the old socket is closed and everything continues from the new one.
     */
    /* package */ void moveToNewPort() throws IOException {
        final DatagramSocket moved = new DatagramSocket(new InetSocketAddress("127.0.0.1", 0));
        moved.setSoTimeout(socket_.getSoTimeout());
        socket_.close();
        socket_ = moved;
    }

    /**
     * MOBIKE (RFC 4555 3.5): tells the server this SA now lives at our current address.
     *
     * @return the server's response, which must carry NAT detection payloads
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
     * An ESP packet for our Child SA's SPI whose contents are garbage, as an attacker who knows
     * the SPI (it is sent in the clear) but not the keys could send.
     */
    /* package */ byte[] forgedEsp() {
        return forgedEsp(64);
    }

    /**
     * As {@link #forgedEsp()}, with {@code length} bytes of garbage after the SPI and sequence
     * number.
     */
    /* package */ byte[] forgedEsp(
            final int length) {
        return Bytes.concat(Bytes.intToBytes(child_.getOutboundSpi()), Bytes.intToBytes(1_000_000),
                Bytes.random(length));
    }

    /**
     * Sends from a throwaway socket at a different address, e.g. to forge packets.
     */
    /* package */ void sendFromElsewhere(
            final byte[] datagram) throws IOException {
        try (DatagramSocket other = new DatagramSocket(new InetSocketAddress("127.0.0.1", 0))) {
            other.send(new DatagramPacket(datagram, datagram.length, natTraversalAddress_));
        }
    }

    /**
     * Sends an IKE message to the NAT-T port from a throwaway socket at a different address, as a
     * client whose NAT mapping changed would, and returns the answer to it there (without its
     * non-ESP marker).
     */
    /* package */ byte[] exchangeFromElsewhere(
            final byte[] message) throws IOException {
        try (DatagramSocket other = new DatagramSocket(new InetSocketAddress("127.0.0.1", 0))) {
            other.setSoTimeout(socket_.getSoTimeout());
            final byte[] datagram = Bytes.concat(new byte[MARKER], message);
            other.send(new DatagramPacket(datagram, datagram.length, natTraversalAddress_));
            final byte[] buffer = new byte[65_535];
            final DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
            try {
                other.receive(packet);
            } catch (final SocketTimeoutException e) {
                throw new IOException("Timed out waiting for the server", e);
            }
            return Arrays.copyOfRange(buffer, MARKER, packet.getLength());
        }
    }

    /* package */ int getVirtualIp() {
        return virtualIp_;
    }

    /* package */ int getDnsServer() {
        return dnsServer_;
    }

    /**
     * Runs only IKE_SA_INIT and then goes quiet, leaving a half-open SA on the server, as a
     * scanner or a client that gives up would. A COOKIE challenge is answered.
     */
    /* package */ void initOnly() throws IOException {
        final IkeMessage response = init(true);
        if (response.first(PayloadType.KE).isEmpty()) {
            throw new IOException("IKE_SA_INIT failed: " + response.notifies());
        }
    }

    /**
     * Sends one IKE_SA_INIT whose KE payload is all zeros (degenerate in every group: 0 for MODP,
     * a small-order point for Curve25519, off the curve for ECP), and waits for any answer.
     *
     * @throws IOException if none comes within the timeout
     */
    /* package */ byte[] initWithInvalidPublicValue() throws IOException {
        final KeyExchange keyExchange = KeyExchange.generate(suite_.dhGroup());
        final List<Payload> payloads = ImmutableList.of(
                Payload.of(PayloadType.SA, ikeProposal(suite_).encode()),
                Payload.of(PayloadType.KE, new KePayload(suite_.dhGroup(),
                        new byte[keyExchange.getPublicValue().length]).encode()),
                Payload.of(PayloadType.NONCE, Bytes.random(32)));
        spiI_ = Bytes.randomLong();
        return exchange(IkeMessage.encode(requestHeader(ExchangeType.IKE_SA_INIT, 0L, 0L), payloads), ikeAddress_,
                false);
    }

    /**
     * Sends one IKE_SA_INIT, valid but for an empty Notify payload, without waiting for an answer,
     * as a spoofed source would.
     */
    /* package */ void sendInitWithMalformedNotify() throws IOException {
        spiI_ = Bytes.randomLong();
        final KeyExchange keyExchange = KeyExchange.generate(suite_.dhGroup());
        final List<Payload> payloads = ImmutableList.of(
                Payload.of(PayloadType.SA, ikeProposal(suite_).encode()),
                Payload.of(PayloadType.KE, new KePayload(suite_.dhGroup(), keyExchange.getPublicValue()).encode()),
                Payload.of(PayloadType.NONCE, Bytes.random(32)),
                Payload.of(PayloadType.NOTIFY, new byte[0]));
        sendRaw(IkeMessage.encode(requestHeader(ExchangeType.IKE_SA_INIT, 0L, 0L), payloads));
    }

    /* package */ byte[] getInitRequest() {
        return initRequest_;
    }

    /* package */ byte[] getInitResponse() {
        return initResponse_;
    }

    /**
     * Sends one IKE_SA_INIT without answering a COOKIE challenge, as a spoofed source effectively
     * does, and returns the server's reply.
     */
    /* package */ IkeMessage initIgnoringCookies() throws IOException {
        return init(false);
    }

    /**
     * Sends IKE_SA_INIT with {@code cookie} as its first payload, e.g. a forged one.
     */
    /* package */ IkeMessage initWithCookie(
            final byte[] cookie) throws IOException {
        spiI_ = Bytes.randomLong();
        final KeyExchange keyExchange = KeyExchange.generate(suite_.dhGroup());
        final List<Payload> payloads = ImmutableList.of(
                notify(NotifyPayload.of(NotifyType.COOKIE, cookie)),
                Payload.of(PayloadType.SA, ikeProposal(suite_).encode()),
                Payload.of(PayloadType.KE, new KePayload(suite_.dhGroup(), keyExchange.getPublicValue()).encode()),
                Payload.of(PayloadType.NONCE, Bytes.random(32)));
        return IkeMessage.parse(exchange(IkeMessage.encode(requestHeader(ExchangeType.IKE_SA_INIT, 0L, 0L), payloads),
                ikeAddress_, false)).plain();
    }

    /**
     * Sends a datagram to the NAT-T port behind a non-ESP marker, as an IKE message, without
     * waiting for an answer.
     */
    /* package */ void sendRawIke(
            final byte[] message) throws IOException {
        send(Bytes.concat(new byte[MARKER], message), natTraversalAddress_);
    }

    /**
     * An IKE header for this SA, for hand-built messages.
     */
    /* package */ IkeHeader header(
            final ExchangeType exchange,
            final long messageId) {
        return requestHeader(exchange, spiR_, messageId);
    }

    /* package */ boolean wasCookieChallenged() {
        return cookieChallenged_;
    }

    /**
     * Sends one raw datagram to the IKE port and does not wait for an answer.
     */
    /* package */ void sendRaw(
            final byte[] datagram) throws IOException {
        send(datagram, ikeAddress_);
    }

    /**
     * Runs IKE_SA_INIT and IKE_AUTH.
     *
     * @return the IKE_AUTH response, decrypted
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
     * Sends IKE_AUTH (message ID 1) on the IKE SA from the last {@link #init}; may be repeated
     * after a request the server dropped.
     */
    /* package */ IkeMessage auth(
            final String identity,
            final String psk,
            final UnaryOperator<List<Payload>> edit) throws IOException {
        final IdPayload idi = IdPayload.forIdentity(identity);
        final byte[] padKey = suite_.prf().apply(psk.getBytes(StandardCharsets.UTF_8), KEY_PAD);
        // RFC 8784: with a PPK agreed, AUTH uses SK_pi and SK_pr with the PPK mixed in; NO_PPK_AUTH
        // is the AUTH data computed without it.
        final IkeKeys authKeys = ppkAgreed_ ? keys_.withPpk(suite_.prf(), ppk_) : keys_;
        final byte[] macedIdI = suite_.prf().apply(authKeys.skPi(), idi.encode());
        final byte[] auth = suite_.prf().apply(padKey, initRequest_, nonceR_, macedIdI);
        final List<Payload> ppkPayloads = Lists.newArrayList();
        if (ppkAgreed_ && ppkId_ != null) {
            ppkPayloads.add(notify(NotifyPayload.of(NotifyType.PPK_IDENTITY,
                    Bytes.concat(new byte[] {2}, ppkId_.getBytes(StandardCharsets.UTF_8)))));
        }
        if (ppkAgreed_ && noPpkAuth_) {
            ppkPayloads.add(notify(NotifyPayload.of(NotifyType.NO_PPK_AUTH, suite_.prf().apply(padKey, initRequest_,
                    nonceR_, suite_.prf().apply(keys_.skPi(), idi.encode())))));
        }
        final int ourSpi = Bytes.randomInt() | 0x10000;
        final List<Payload> payloads = edit.apply(ImmutableList.<Payload>builder().addAll(ImmutableList.of(
                Payload.of(PayloadType.IDI, idi.encode()),
                Payload.of(PayloadType.AUTH, new AuthPayload(AuthPayload.SHARED_KEY, auth).encode()),
                Payload.of(PayloadType.CP, new CpPayload(CpPayload.CFG_REQUEST, ImmutableList.of(
                        new CpPayload.Attribute(CpPayload.INTERNAL_IP4_ADDRESS, new byte[0]),
                        new CpPayload.Attribute(CpPayload.INTERNAL_IP4_DNS, new byte[0]))).encode()),
                Payload.of(PayloadType.SA, espProposal(childSuite_, 0, ourSpi).encode()),
                Payload.of(PayloadType.TSI, everything().encode()),
                Payload.of(PayloadType.TSR, everything().encode()),
                notify(NotifyPayload.of(NotifyType.INITIAL_CONTACT)),
                notify(NotifyPayload.of(NotifyType.MOBIKE_SUPPORTED)))).addAll(ppkPayloads).build());
        nextMessageId_ = 1L;
        final IkeMessage authResponse = request(ExchangeType.IKE_AUTH, payloads);
        ppkUsed_ = ppkAgreed_ && authResponse.findNotify(NotifyType.PPK_IDENTITY).isPresent();
        if (ppkUsed_) {
            // Child SAs and rekeys derive from the mixed SK_d from here on.
            keys_ = authKeys;
        }

        if (authResponse.first(PayloadType.AUTH).isPresent()) {
            final IdPayload idr = IdPayload.parse(authResponse.first(PayloadType.IDR).orElseThrow().body());
            final byte[] expected = suite_.prf().apply(padKey, initResponse_, nonceI_,
                    suite_.prf().apply((ppkUsed_ ? authKeys : keys_).skPr(), idr.encode()));
            if (!Arrays.equals(expected, AuthPayload.parse(authResponse.first(PayloadType.AUTH).orElseThrow().body())
                    .data())) {
                throw new IOException("The server's AUTH payload does not verify");
            }
        }
        if (authResponse.first(PayloadType.SA).isPresent()) {
            for (final CpPayload.Attribute attribute : CpPayload.parse(
                    authResponse.first(PayloadType.CP).orElseThrow().body()).attributes()) {
                if (attribute.type() == CpPayload.INTERNAL_IP4_ADDRESS) {
                    virtualIp_ = ByteBuffer.wrap(attribute.value()).getInt();
                } else if (attribute.type() == CpPayload.INTERNAL_IP4_DNS) {
                    dnsServer_ = ByteBuffer.wrap(attribute.value()).getInt();
                }
            }
            child_ = childFrom(authResponse, ourSpi, null, nonceI_, nonceR_);
        }
        return authResponse;
    }

    /**
     * IKE_SA_INIT. With {@code answerCookies}, a COOKIE challenge (RFC 7296 2.6) is answered by
     * resending the same request with the cookie as its first payload, as any real client does.
     *
     * @return the server's (final) response
     */
    private IkeMessage init(
            final boolean answerCookies) throws IOException {
        spiI_ = Bytes.randomLong();
        keyExchange_ = KeyExchange.generate(suite_.dhGroup());
        nonceI_ = Bytes.random(32);
        final ImmutableList.Builder<Payload> initPayloads = ImmutableList.<Payload>builder()
                .add(Payload.of(PayloadType.SA, ikeProposal(suite_).encode()))
                .add(Payload.of(PayloadType.KE,
                        new KePayload(suite_.dhGroup(), keyExchange_.getPublicValue()).encode()))
                .add(Payload.of(PayloadType.NONCE, nonceI_))
                .add(notify(NotifyPayload.of(NotifyType.NAT_DETECTION_SOURCE_IP, Bytes.random(20))))
                .add(notify(NotifyPayload.of(NotifyType.NAT_DETECTION_DESTINATION_IP, Bytes.random(20))));
        if (ppk_ != null) {
            initPayloads.add(notify(NotifyPayload.of(NotifyType.USE_PPK)));
        }
        final List<Payload> payloads = initPayloads.build();
        initRequest_ = IkeMessage.encode(requestHeader(ExchangeType.IKE_SA_INIT, 0L, 0L), payloads);
        initResponse_ = exchange(initRequest_, ikeAddress_, false);
        IkeMessage response = IkeMessage.parse(initResponse_).plain();

        final java.util.Optional<NotifyPayload> cookie = response.findNotify(NotifyType.COOKIE);
        if (cookie.isPresent() && response.first(PayloadType.KE).isEmpty()) {
            cookieChallenged_ = true;
            if (!answerCookies) {
                return response;
            }
            final List<Payload> retry = ImmutableList.<Payload>builder()
                    .add(notify(NotifyPayload.of(NotifyType.COOKIE, cookie.get().data())))
                    .addAll(payloads)
                    .build();
            initRequest_ = IkeMessage.encode(requestHeader(ExchangeType.IKE_SA_INIT, 0L, 0L), retry);
            initResponse_ = exchange(initRequest_, ikeAddress_, false);
            response = IkeMessage.parse(initResponse_).plain();
        }

        ppkAgreed_ = ppk_ != null && response.findNotify(NotifyType.USE_PPK).isPresent();
        ppkUsed_ = false;
        if (response.first(PayloadType.KE).isPresent()) {
            spiR_ = response.header().responderSpi();
            nonceR_ = response.first(PayloadType.NONCE).orElseThrow().body();
            final byte[] sharedSecret = keyExchange_.computeSharedSecret(
                    KePayload.parse(response.first(PayloadType.KE).orElseThrow().body()).data());
            keys_ = IkeKeys.derive(suite_, sharedSecret, nonceI_, nonceR_, spiI_, spiR_);
            nextMessageId_ = 1L;
        }
        return response;
    }

    /**
     * Encrypts a request on this IKE SA with the next message ID, without sending it.
     */
    /* package */ byte[] encryptRequest(
            final ExchangeType exchange,
            final List<Payload> payloads) {
        return encryptRequest(exchange, nextMessageId_++, payloads);
    }

    /**
     * Encrypts a request on this IKE SA with any message ID, without sending it.
     */
    /* package */ byte[] encryptRequest(
            final ExchangeType exchange,
            final long messageId,
            final List<Payload> payloads) {
        return IkeMessage.encodeEncrypted(requestHeader(exchange, spiR_, messageId), payloads, keys_.inbound());
    }

    /**
     * Sends any request on the established IKE SA and returns the decrypted response.
     */
    /* package */ IkeMessage rawRequest(
            final ExchangeType exchange,
            final List<Payload> payloads) throws IOException {
        return request(exchange, payloads);
    }

    /* package */ int childInboundSpi() {
        return child_.getInboundSpi();
    }

    /**
     * Rekeys the current Child SA (with PFS) but, unlike {@link #rekeyChild()}, never deletes the
     * old one.
     *
     * @return the server's response; on success the new Child SA is current
     */
    /* package */ IkeMessage rekeyChildKeepingOld() throws IOException {
        return rekeyChild(child_.getInboundSpi());
    }

    /**
     * Asks to rekey the Child SA the server knows by our inbound SPI {@code spi}.
     */
    /* package */ IkeMessage rekeyChild(
            final int spi) throws IOException {
        final KeyExchange keyExchange = KeyExchange.generate(suite_.dhGroup());
        final byte[] nonceI = Bytes.random(32);
        final int ourSpi = Bytes.randomInt() | 0x10000;
        final NotifyPayload rekey = new NotifyPayload(SaPayload.PROTOCOL_ESP, Bytes.intToBytes(spi),
                NotifyType.REKEY_SA, new byte[0]);
        final IkeMessage response = request(ExchangeType.CREATE_CHILD_SA, ImmutableList.of(
                notify(rekey),
                Payload.of(PayloadType.SA, espProposal(childSuite_, suite_.dhGroup(), ourSpi).encode()),
                Payload.of(PayloadType.NONCE, nonceI),
                Payload.of(PayloadType.KE, new KePayload(suite_.dhGroup(), keyExchange.getPublicValue()).encode()),
                Payload.of(PayloadType.TSI, everything().encode()),
                Payload.of(PayloadType.TSR, everything().encode())));
        if (response.first(PayloadType.SA).isPresent()) {
            final byte[] nonceR = response.first(PayloadType.NONCE).orElseThrow().body();
            final byte[] sharedSecret = keyExchange.computeSharedSecret(
                    KePayload.parse(response.first(PayloadType.KE).orElseThrow().body()).data());
            child_ = childFrom(response, ourSpi, sharedSecret, nonceI, nonceR);
        }
        return response;
    }

    /**
     * Rekeys the Child SA with PFS (CREATE_CHILD_SA with REKEY_SA and a KE payload), then deletes
     * the old one, as iOS does.
     */
    /* package */ void rekeyChild() throws IOException {
        final ChildSa old = child_;
        if (rekeyChild(old.getInboundSpi()).first(PayloadType.SA).isEmpty()) {
            throw new IOException("Child SA rekey failed");
        }

        final IkeMessage deleted = request(ExchangeType.INFORMATIONAL, ImmutableList.of(Payload.of(PayloadType.DELETE,
                new DeletePayload(SaPayload.PROTOCOL_ESP, ImmutableList.of(old.getInboundSpi())).encode())));
        if (deleted.first(PayloadType.DELETE).isEmpty()) {
            throw new IOException("The server did not confirm the Child SA delete");
        }
    }

    /**
     * Rekeys the IKE SA (CREATE_CHILD_SA with an IKE proposal, RFC 7296 2.18) and moves to the
     * new one, without deleting the old one.
     *
     * @return the server's response, from the old IKE SA
     */
    /* package */ IkeMessage rekeyIke() throws IOException {
        final KeyExchange keyExchange = KeyExchange.generate(suite_.dhGroup());
        final byte[] nonceI = Bytes.random(32);
        final long newSpiI = Bytes.randomLong() | 1L;
        final SaPayload offered = new SaPayload(ImmutableList.of(
                new Proposal(1, SaPayload.PROTOCOL_IKE, Bytes.longToBytes(newSpiI), suite_.transforms())));
        final IkeMessage response = request(ExchangeType.CREATE_CHILD_SA, ImmutableList.of(
                Payload.of(PayloadType.SA, offered.encode()),
                Payload.of(PayloadType.NONCE, nonceI),
                Payload.of(PayloadType.KE, new KePayload(suite_.dhGroup(), keyExchange.getPublicValue()).encode())));
        if (response.first(PayloadType.SA).isPresent()) {
            final Proposal accepted = SaPayload.parse(response.first(PayloadType.SA).orElseThrow().body())
                    .proposals().get(0);
            final long newSpiR = ByteBuffer.wrap(accepted.spi()).getLong();
            final byte[] nonceR = response.first(PayloadType.NONCE).orElseThrow().body();
            final byte[] sharedSecret = keyExchange.computeSharedSecret(
                    KePayload.parse(response.first(PayloadType.KE).orElseThrow().body()).data());
            keys_ = IkeKeys.deriveRekey(suite_.prf(), keys_.skD(), suite_, sharedSecret, nonceI, nonceR, newSpiI,
                    newSpiR);
            spiI_ = newSpiI;
            spiR_ = newSpiR;
            nextMessageId_ = 0L;
        }
        return response;
    }

    /**
     * Sends an empty INFORMATIONAL request (a liveness check) and waits for the answer.
     */
    /* package */ IkeMessage informational(
            final List<Payload> payloads) throws IOException {
        return request(ExchangeType.INFORMATIONAL, payloads);
    }

    /* package */ void disconnect() throws IOException {
        request(ExchangeType.INFORMATIONAL, ImmutableList.of(Payload.of(PayloadType.DELETE,
                new DeletePayload(SaPayload.PROTOCOL_IKE, ImmutableList.of()).encode())));
    }

    /**
     * Sends a raw request and returns the raw response, for retransmission tests.
     */
    /* package */ byte[] exchange(
            final byte[] message,
            final InetSocketAddress to,
            final boolean natTraversal) throws IOException {
        send(natTraversal ? Bytes.concat(new byte[MARKER], message) : message, to);
        while (true) {
            final byte[] datagram = receive();
            if (natTraversal) {
                if (datagram.length > MARKER && ByteBuffer.wrap(datagram).getInt() == 0) {
                    return Arrays.copyOfRange(datagram, MARKER, datagram.length);
                }
            } else {
                return datagram;
            }
        }
    }

    /**
     * Sends a liveness check (an empty INFORMATIONAL) on this IKE SA but addressed to responder
     * SPI {@code spiR}, as if the server had forgotten the SA, and returns the raw response.
     */
    /* package */ byte[] livenessCheckTo(
            final long spiR) throws IOException {
        final byte[] request = IkeMessage.encodeEncrypted(requestHeader(ExchangeType.INFORMATIONAL, spiR,
                nextMessageId_), ImmutableList.of(), keys_.inbound());
        return exchange(request, natTraversalAddress_, true);
    }

    /**
     * Waits for the next IKE message on the NAT-T port, without its non-ESP marker.
     */
    /* package */ byte[] receiveIke() throws IOException {
        while (true) {
            final byte[] datagram = receive();
            if (datagram.length > MARKER && ByteBuffer.wrap(datagram).getInt() == 0) {
                return Arrays.copyOfRange(datagram, MARKER, datagram.length);
            }
        }
    }

    /* package */ long getInitiatorSpi() {
        return spiI_;
    }

    /* package */ long getResponderSpi() {
        return spiR_;
    }

    /* package */ long getNextMessageId() {
        return nextMessageId_;
    }

    // ESP

    /* package */ void sendPacket(
            final byte[] ipPacket) throws IOException {
        send(child_.seal(ipPacket), natTraversalAddress_);
    }

    /**
     * Seals an IPv4 packet into ESP without sending it, e.g. to send packets out of order.
     */
    /* package */ byte[] seal(
            final byte[] ipPacket) {
        return child_.seal(ipPacket);
    }

    /* package */ void sendEsp(
            final byte[] esp) throws IOException {
        send(esp, natTraversalAddress_);
    }

    /**
     * Waits for the next IPv4 packet through the tunnel, skipping anything else.
     */
    /* package */ byte[] receivePacket() throws IOException {
        while (true) {
            final byte[] datagram = receive();
            if (datagram.length <= MARKER || ByteBuffer.wrap(datagram).getInt() == 0) {
                continue;
            }
            final ChildSa.Opened opened = child_.open(datagram, datagram.length);
            if (opened != null && opened.content() == ChildSa.Content.IPV4) {
                return opened.packet();
            }
        }
    }

    // Helpers

    private IkeMessage request(
            final ExchangeType exchange,
            final List<Payload> payloads) throws IOException {
        final long messageId = nextMessageId_++;
        final byte[] request = IkeMessage.encodeEncrypted(requestHeader(exchange, spiR_, messageId), payloads,
                keys_.inbound());
        final byte[] response = exchange(request, natTraversalAddress_, true);
        return IkeMessage.parse(response).decrypt(keys_.outbound());
    }

    private IkeHeader requestHeader(
            final ExchangeType exchange,
            final long spiR,
            final long messageId) {
        return new IkeHeader(spiI_, spiR, 0, 2, 0, exchange.getValue(), IkeHeader.FLAG_INITIATOR, messageId, 0L);
    }

    private ChildSa childFrom(
            final IkeMessage response,
            final int ourSpi,
            final byte[] sharedSecret,
            final byte[] nonceI,
            final byte[] nonceR) {
        final Proposal accepted = SaPayload.parse(response.first(PayloadType.SA).orElseThrow().body())
                .proposals().get(0);
        final PacketCipher[] ciphers = ChildSa.deriveCiphers(suite_.prf(), keys_.skD(), childSuite_, sharedSecret,
                nonceI, nonceR);
        // We are the initiator: we send with the initiator-to-responder keys.
        return new ChildSa(null, ourSpi, ByteBuffer.wrap(accepted.spi()).getInt(), childSuite_, ciphers[1],
                ciphers[0], everything(), everything(), 0L);
    }

    private static SaPayload ikeProposal(
            final IkeSuite suite) {
        return new SaPayload(ImmutableList.of(
                new Proposal(1, SaPayload.PROTOCOL_IKE, new byte[0], suite.transforms())));
    }

    private static SaPayload espProposal(
            final ChildSuite suite,
            final int pfsGroup,
            final int spi) {
        final ChildSuite offered = new ChildSuite(suite.encryption(), suite.keyBits(), suite.integrity(), pfsGroup);
        return new SaPayload(ImmutableList.of(new Proposal(1, SaPayload.PROTOCOL_ESP, Bytes.intToBytes(spi),
                offered.transforms())));
    }

    private static TsPayload everything() {
        return new TsPayload(ImmutableList.of(TsPayload.TrafficSelector.ipv4(0, -1)));
    }

    private static Payload notify(
            final NotifyPayload notify) {
        return Payload.of(PayloadType.NOTIFY, notify.encode());
    }

    private void send(
            final byte[] datagram,
            final InetSocketAddress to) throws IOException {
        socket_.send(new DatagramPacket(datagram, datagram.length, to));
    }

    private byte[] receive() throws IOException {
        final byte[] buffer = new byte[65_535];
        final DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
        try {
            socket_.receive(packet);
        } catch (final SocketTimeoutException e) {
            throw new IOException("Timed out waiting for the server", e);
        }
        return Arrays.copyOf(buffer, packet.getLength());
    }

    @Override
    public void close() {
        socket_.close();
    }

}
