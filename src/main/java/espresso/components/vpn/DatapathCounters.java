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

package espresso.components.vpn;

import espresso.engine.ike.sa.IkeStats;
import espresso.engine.net.NetStackStats;

import java.util.concurrent.atomic.LongAdder;

/**
 * The {@link VpnDatapath}'s counters. Counted on the event loop or a {@link CryptoThread}, read from
 * any thread.
 */
final class DatapathCounters {

    private final LongAdder datagrams_;
    private final LongAdder ikeMessages_;
    private final LongAdder espPackets_;
    private final LongAdder natKeepalives_;
    private final LongAdder malformed_;
    private final LongAdder espAuthFailures_;
    private final LongAdder espReplays_;
    private final LongAdder espDropped_;
    private final LongAdder espOutsideSelectors_;
    private final LongAdder sendDropped_;
    private final LongAdder cryptoDropped_;

    /* package */ DatapathCounters() {
        datagrams_ = new LongAdder();
        ikeMessages_ = new LongAdder();
        espPackets_ = new LongAdder();
        natKeepalives_ = new LongAdder();
        malformed_ = new LongAdder();
        espAuthFailures_ = new LongAdder();
        espReplays_ = new LongAdder();
        espDropped_ = new LongAdder();
        espOutsideSelectors_ = new LongAdder();
        sendDropped_ = new LongAdder();
        cryptoDropped_ = new LongAdder();
    }

    /**
     * The server's counters, with the live SA counts and the responder's and network stack's.
     */
    /* package */ VpnServer.Stats stats(
            final long[] live,
            final IkeStats ike,
            final NetStackStats net) {
        return new VpnServer.Stats(
                (int) live[0],
                (int) live[1],
                (int) live[2],
                live[3],
                datagrams_.sum(),
                ikeMessages_.sum(),
                espPackets_.sum(),
                natKeepalives_.sum(),
                malformed_.sum(),
                espAuthFailures_.sum(),
                espReplays_.sum(),
                espDropped_.sum(),
                espOutsideSelectors_.sum(),
                sendDropped_.sum(),
                cryptoDropped_.sum(),
                ike.getEstablished(),
                ike.getAuthFailures(),
                ike.getDropped(),
                ike.getRekeys(),
                ike.getRekeysRefused(),
                ike.getCookiesSent(),
                ike.getHalfOpenEvicted(),
                ike.getHalfOpenRefused(),
                ike.getKeyExchangeCeilingRefused(),
                ike.getUnknownSpiNotifies(),
                net.getTcpFlows(),
                net.getUdpFlows(),
                net.getTcpFlowsOpened(),
                net.getUdpFlowsOpened(),
                net.getRefused());
    }

    /* package */ void countDatagrams() {
        datagrams_.increment();
    }

    /* package */ void countIkeMessages() {
        ikeMessages_.increment();
    }

    /* package */ void countEspPackets() {
        espPackets_.increment();
    }

    /* package */ void countNatKeepalives() {
        natKeepalives_.increment();
    }

    /* package */ void countMalformed() {
        malformed_.increment();
    }

    /* package */ void countEspAuthFailures() {
        espAuthFailures_.increment();
    }

    /* package */ void countEspReplays() {
        espReplays_.increment();
    }

    /* package */ void countEspDropped() {
        espDropped_.increment();
    }

    /* package */ void countEspOutsideSelectors() {
        espOutsideSelectors_.increment();
    }

    /* package */ void countSendDropped() {
        sendDropped_.increment();
    }

    /* package */ void countCryptoDropped() {
        cryptoDropped_.increment();
    }

}
