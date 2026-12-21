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

import com.google.common.collect.ImmutableList;
import com.google.common.collect.Lists;
import com.google.common.primitives.Ints;
import com.google.common.primitives.Longs;
import espresso.engine.crypto.Bytes;
import espresso.engine.crypto.KeyExchange;
import espresso.engine.crypto.PacketCipher;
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
import espresso.engine.ike.sa.ChildSa;
import espresso.engine.ike.sa.ChildSuite;
import espresso.engine.ike.sa.IkeKeys;
import espresso.engine.ike.sa.IkeSuite;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.function.UnaryOperator;

import static com.google.common.primitives.Bytes.concat;

/**
 * The IKE side of a test IKE peer ({@link TestIkeInitiator}): IKE_SA_INIT, answering a COOKIE
 * challenge, IKE_AUTH with a pre-shared key and optionally a post-quantum preshared key, rekeys of
 * the Child and IKE SAs, and INFORMATIONAL requests.
 */
abstract class AbstractTestIkeInitiator extends AbstractTestIkePeer {

    private static final byte[] KEY_PAD = "Key Pad for IKEv2".getBytes(StandardCharsets.US_ASCII);

    private final IkeSuite suite_;
    private final ChildSuite childSuite_;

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
    private int virtualIp_;
    private int dnsServer_;

    // A post-quantum preshared key to offer (RFC 8784), and how the exchange went.
    private byte[] ppk_;
    private String ppkId_;
    private boolean noPpkAuth_;
    private boolean ppkAgreed_;
    private boolean ppkUsed_;

    /* package */ AbstractTestIkeInitiator(
            final InetSocketAddress ikeAddress,
            final InetSocketAddress natTraversalAddress,
            final IkeSuite suite,
            final ChildSuite childSuite) throws IOException {
        super(ikeAddress, natTraversalAddress);
        suite_ = suite;
        childSuite_ = childSuite;
    }

    /**
     * The post-quantum preshared key to offer; see {@link TestIkeInitiator#withPpk}.
     */
    /* package */ void setPpk(
            final String ppkId,
            final byte[] ppk,
            final boolean noPpkAuth) {
        ppkId_ = ppkId;
        ppk_ = ppk;
        noPpkAuth_ = noPpkAuth;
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

    /* package */ boolean wasCookieChallenged() {
        return cookieChallenged_;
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
                    concat(new byte[] {2}, ppkId_.getBytes(StandardCharsets.UTF_8)))));
        }

        if (ppkAgreed_ && noPpkAuth_) {
            final byte[] unmixedMacedIdI = suite_.prf().apply(keys_.skPi(), idi.encode());
            final byte[] noPpkAuth = suite_.prf().apply(padKey, initRequest_, nonceR_, unmixedMacedIdI);
            ppkPayloads.add(notify(NotifyPayload.of(NotifyType.NO_PPK_AUTH, noPpkAuth)));
        }

        final int ourSpi = Bytes.randomInt() | 0x10000;
        final byte[] childProposal = espProposal(childSuite_, 0, ourSpi).encode();
        final byte[] tsi = everything().encode();
        final byte[] tsr = everything().encode();
        final List<Payload> usual = ImmutableList.<Payload>builder()
                .add(Payload.of(PayloadType.IDI, idi.encode()))
                .add(Payload.of(PayloadType.AUTH, new AuthPayload(AuthPayload.SHARED_KEY, auth).encode()))
                .add(Payload.of(PayloadType.CP, new CpPayload(CpPayload.CFG_REQUEST, ImmutableList.of(
                        new CpPayload.Attribute(CpPayload.INTERNAL_IP4_ADDRESS, new byte[0]),
                        new CpPayload.Attribute(CpPayload.INTERNAL_IP4_DNS, new byte[0]))).encode()))
                .add(Payload.of(PayloadType.SA, childProposal))
                .add(Payload.of(PayloadType.TSI, tsi))
                .add(Payload.of(PayloadType.TSR, tsr))
                .add(notify(NotifyPayload.of(NotifyType.INITIAL_CONTACT)))
                .add(notify(NotifyPayload.of(NotifyType.MOBIKE_SUPPORTED)))
                .addAll(ppkPayloads)
                .build();
        final List<Payload> payloads = edit.apply(usual);
        nextMessageId_ = 1L;
        final IkeMessage authResponse = request(ExchangeType.IKE_AUTH, payloads);
        ppkUsed_ = ppkAgreed_ && authResponse.findNotify(NotifyType.PPK_IDENTITY).isPresent();
        if (ppkUsed_) {
            // Child SAs and rekeys derive from the mixed SK_d from here on.
            keys_ = authKeys;
        }

        if (authResponse.first(PayloadType.AUTH).isPresent()) {
            final IdPayload idr = IdPayload.parse(body(authResponse, PayloadType.IDR));
            final IkeKeys responderKeys = ppkUsed_ ? authKeys : keys_;
            final byte[] macedIdR = suite_.prf().apply(responderKeys.skPr(), idr.encode());
            final byte[] expected = suite_.prf().apply(padKey, initResponse_, nonceI_, macedIdR);
            final byte[] sent = AuthPayload.parse(body(authResponse, PayloadType.AUTH)).data();
            if (!Arrays.equals(expected, sent)) {
                throw new IOException("The server's AUTH payload does not verify");
            }
        }

        if (authResponse.first(PayloadType.SA).isPresent()) {
            for (final CpPayload.Attribute attribute : CpPayload.parse(body(authResponse, PayloadType.CP))
                    .attributes()) {
                if (attribute.type() == CpPayload.INTERNAL_IP4_ADDRESS) {
                    virtualIp_ = ByteBuffer.wrap(attribute.value()).getInt();
                } else if (attribute.type() == CpPayload.INTERNAL_IP4_DNS) {
                    dnsServer_ = ByteBuffer.wrap(attribute.value()).getInt();
                }
            }

            setChild(childFrom(authResponse, ourSpi, null, nonceI_, nonceR_));
        }

        return authResponse;
    }

    /**
     * Rekeys the current Child SA (with PFS) but, unlike {@link #rekeyChild()}, never deletes the
     * old one.
     *
     * <p>Returns the server's response; on success the new Child SA is current.
     */
    /* package */ IkeMessage rekeyChildKeepingOld() throws IOException {
        final ChildSa current = getChild();
        return rekeyChild(current.getInboundSpi());
    }

    /**
     * Asks to rekey the Child SA the server knows by our inbound SPI {@code spi}.
     */
    /* package */ IkeMessage rekeyChild(
            final int spi) throws IOException {
        final KeyExchange keyExchange = KeyExchange.generate(suite_.dhGroup());
        final byte[] nonceI = Bytes.random(32);
        final int ourSpi = Bytes.randomInt() | 0x10000;
        final NotifyPayload rekey = new NotifyPayload(SaPayload.PROTOCOL_ESP, Ints.toByteArray(spi),
                NotifyType.REKEY_SA, new byte[0]);
        final byte[] childProposal = espProposal(childSuite_, suite_.dhGroup(), ourSpi).encode();
        final byte[] tsi = everything().encode();
        final byte[] tsr = everything().encode();
        final IkeMessage response = request(ExchangeType.CREATE_CHILD_SA, ImmutableList.of(
                notify(rekey),
                Payload.of(PayloadType.SA, childProposal),
                Payload.of(PayloadType.NONCE, nonceI),
                Payload.of(PayloadType.KE, new KePayload(suite_.dhGroup(), keyExchange.getPublicValue()).encode()),
                Payload.of(PayloadType.TSI, tsi),
                Payload.of(PayloadType.TSR, tsr)));
        if (response.first(PayloadType.SA).isPresent()) {
            final byte[] nonceR = response.first(PayloadType.NONCE).orElseThrow().body();
            final byte[] sharedSecret = keyExchange.computeSharedSecret(
                    KePayload.parse(body(response, PayloadType.KE)).data());
            setChild(childFrom(response, ourSpi, sharedSecret, nonceI, nonceR));
        }

        return response;
    }

    /**
     * Rekeys the Child SA with PFS (CREATE_CHILD_SA with REKEY_SA and a KE payload), then deletes
     * the old one, as iOS does.
     */
    /* package */ void rekeyChild() throws IOException {
        final ChildSa old = getChild();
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
     * <p>Returns the server's response, from the old IKE SA.
     */
    /* package */ IkeMessage rekeyIke() throws IOException {
        final KeyExchange keyExchange = KeyExchange.generate(suite_.dhGroup());
        final byte[] nonceI = Bytes.random(32);
        final long newSpiI = Bytes.randomLong() | 1L;
        final SaPayload offered = new SaPayload(ImmutableList.of(
                new Proposal(1, SaPayload.PROTOCOL_IKE, Longs.toByteArray(newSpiI), suite_.transforms())));
        final IkeMessage response = request(ExchangeType.CREATE_CHILD_SA, ImmutableList.of(
                Payload.of(PayloadType.SA, offered.encode()),
                Payload.of(PayloadType.NONCE, nonceI),
                Payload.of(PayloadType.KE, new KePayload(suite_.dhGroup(), keyExchange.getPublicValue()).encode())));
        if (response.first(PayloadType.SA).isPresent()) {
            final Proposal accepted = SaPayload.parse(body(response, PayloadType.SA))
                    .proposals()
                    .get(0);
            final long newSpiR = ByteBuffer.wrap(accepted.spi()).getLong();
            final byte[] nonceR = response.first(PayloadType.NONCE).orElseThrow().body();
            final byte[] sharedSecret = keyExchange.computeSharedSecret(
                    KePayload.parse(body(response, PayloadType.KE)).data());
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

    /* package */ long getInitiatorSpi() {
        return spiI_;
    }

    /* package */ long getResponderSpi() {
        return spiR_;
    }

    /* package */ long getNextMessageId() {
        return nextMessageId_;
    }

    /* package */ IkeSuite getSuite() {
        return suite_;
    }

    /* package */ IkeKeys getKeys() {
        return keys_;
    }

    /**
     * Starts a new IKE SA, as far as the server can tell: a fresh initiator SPI.
     */
    /* package */ void setInitiatorSpi(
            final long spiI) {
        spiI_ = spiI;
    }

    /**
     * The next message ID, taken for a request.
     */
    /* package */ long takeMessageId() {
        return nextMessageId_++;
    }

    /**
     * IKE_SA_INIT. With {@code answerCookies}, a COOKIE challenge (RFC 7296 2.6) is answered by
     * resending the same request with the cookie as its first payload, as any real client does.
     *
     * <p>Returns the server's (final) response.
     */
    /* package */ IkeMessage init(
            final boolean answerCookies) throws IOException {
        spiI_ = Bytes.randomLong();
        keyExchange_ = KeyExchange.generate(suite_.dhGroup());
        nonceI_ = Bytes.random(32);
        final byte[] proposal = ikeProposal(suite_).encode();
        final ImmutableList.Builder<Payload> initPayloads = ImmutableList.<Payload>builder()
                .add(Payload.of(PayloadType.SA, proposal))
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
        initResponse_ = exchange(initRequest_, getIkeAddress(), false);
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
            initResponse_ = exchange(initRequest_, getIkeAddress(), false);
            response = IkeMessage.parse(initResponse_).plain();
        }

        ppkAgreed_ = ppk_ != null && response.findNotify(NotifyType.USE_PPK).isPresent();
        ppkUsed_ = false;
        if (response.first(PayloadType.KE).isPresent()) {
            spiR_ = response.header().responderSpi();
            nonceR_ = response.first(PayloadType.NONCE).orElseThrow().body();
            final byte[] sharedSecret = keyExchange_.computeSharedSecret(
                    KePayload.parse(body(response, PayloadType.KE)).data());
            keys_ = IkeKeys.derive(suite_, sharedSecret, nonceI_, nonceR_, spiI_, spiR_);
            nextMessageId_ = 1L;
        }

        return response;
    }

    /* package */ IkeMessage request(
            final ExchangeType exchange,
            final List<Payload> payloads) throws IOException {
        final long messageId = nextMessageId_++;
        final byte[] request = IkeMessage.encodeEncrypted(requestHeader(exchange, spiR_, messageId), payloads,
                keys_.inbound());
        final byte[] response = exchange(request, getNatTraversalAddress(), true);

        return IkeMessage.parse(response).decrypt(keys_.outbound());
    }

    /* package */ IkeHeader requestHeader(
            final ExchangeType exchange,
            final long spiR,
            final long messageId) {
        return new IkeHeader(spiI_, spiR, 0, 2, 0, exchange.getValue(), IkeHeader.FLAG_INITIATOR, messageId, 0L);
    }

    /**
     * The body of {@code message}'s first payload of {@code type}, which it must have.
     */
    /* package */ static byte[] body(
            final IkeMessage message,
            final int type) {
        final Payload payload = message.first(type).orElseThrow();
        return payload.body();
    }

    private ChildSa childFrom(
            final IkeMessage response,
            final int ourSpi,
            final byte[] sharedSecret,
            final byte[] nonceI,
            final byte[] nonceR) {
        final Proposal accepted = SaPayload.parse(body(response, PayloadType.SA))
                .proposals()
                .get(0);
        final PacketCipher[] ciphers = ChildSa.deriveCiphers(suite_.prf(), keys_.skD(), childSuite_, sharedSecret,
                nonceI, nonceR);

        // We are the initiator: we send with the initiator-to-responder keys.
        return new ChildSa(null, ourSpi, ByteBuffer.wrap(accepted.spi()).getInt(), childSuite_, ciphers[1],
                ciphers[0], everything(), everything(), 0L);
    }

}
