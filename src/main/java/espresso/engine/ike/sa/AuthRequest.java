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

package espresso.engine.ike.sa;

import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.NotifyType;
import espresso.engine.ike.Payload;
import espresso.engine.ike.PayloadType;
import espresso.engine.ike.payload.AuthPayload;
import espresso.engine.ike.payload.CpPayload;
import espresso.engine.ike.payload.IdPayload;
import espresso.engine.ike.payload.NotifyPayload;
import espresso.engine.ike.payload.SaPayload;
import espresso.engine.ike.payload.TsPayload;

import javax.annotation.Nullable;
import java.util.List;
import java.util.Optional;

/**
 * The payloads of an IKE_AUTH request, all parsed up front. Nothing in {@link IkeAuthExchange}
 * may fail once it starts changing state, or a malformed payload could leave an SA half updated with
 * its virtual IP leaked (the Java counterpart of the parsing crashes in Libreswan's
 * CVE-2023-23009 and CVE-2023-38710).
 */
record AuthRequest(
        @Nullable IdPayload idi,
        @Nullable AuthPayload auth,
        @Nullable String requestedServerId,
        @Nullable CpPayload cp,
        @Nullable SaPayload sa,
        @Nullable TsPayload tsi,
        @Nullable TsPayload tsr,
        boolean initialContact,
        boolean mobike,
        boolean transportMode,
        @Nullable byte[] ppkIdentity,
        @Nullable byte[] noPpkAuth) {

    public static AuthRequest parse(
            final IkeMessage request) {
        final List<NotifyPayload> notifies = request.notifies();
        final Optional<Payload> idiPayload = request.first(PayloadType.IDI);
        final Optional<Payload> authPayload = request.first(PayloadType.AUTH);
        final Optional<Payload> idrPayload = request.first(PayloadType.IDR);
        final Optional<Payload> cpPayload = request.first(PayloadType.CP);
        final Optional<Payload> saPayload = request.first(PayloadType.SA);
        final Optional<Payload> tsiPayload = request.first(PayloadType.TSI);
        final Optional<Payload> tsrPayload = request.first(PayloadType.TSR);

        // Parsed in this order, each payload in full, before anything changes.
        return new AuthRequest(
                idiPayload.map(p -> IdPayload.parse(p.body())).orElse(null),
                authPayload.map(p -> AuthPayload.parse(p.body())).orElse(null),
                idrPayload.map(p -> IdPayload.parse(p.body()).identity()).orElse(null),
                cpPayload.map(p -> CpPayload.parse(p.body())).orElse(null),
                saPayload.map(p -> SaPayload.parse(p.body())).orElse(null),
                tsiPayload.map(p -> TsPayload.parse(p.body())).orElse(null),
                tsrPayload.map(p -> TsPayload.parse(p.body())).orElse(null),
                notifies.stream().anyMatch(n -> n.type() == NotifyType.INITIAL_CONTACT),
                notifies.stream().anyMatch(n -> n.type() == NotifyType.MOBIKE_SUPPORTED),
                notifies.stream().anyMatch(n -> n.type() == NotifyType.USE_TRANSPORT_MODE),
                notifyData(notifies, NotifyType.PPK_IDENTITY),
                notifyData(notifies, NotifyType.NO_PPK_AUTH));
    }

    @Nullable
    private static byte[] notifyData(
            final List<NotifyPayload> notifies,
            final int type) {
        return notifies.stream().filter(n -> n.type() == type).findFirst().map(NotifyPayload::data).orElse(null);
    }

}
