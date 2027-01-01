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

package espresso.engine.net;

import java.util.concurrent.atomic.LongAdder;

/**
 * Counters, read by the status API from any thread.
 */
public final class NetStackStats {

    private final LongAdder packetsFromClients_;
    private final LongAdder packetsToClients_;
    private final LongAdder refused_;
    private final LongAdder tcpFlowsOpened_;
    private final LongAdder udpFlowsOpened_;
    private volatile int tcpFlows_;
    private volatile int udpFlows_;

    public NetStackStats() {
        packetsFromClients_ = new LongAdder();
        packetsToClients_ = new LongAdder();
        refused_ = new LongAdder();
        tcpFlowsOpened_ = new LongAdder();
        udpFlowsOpened_ = new LongAdder();
    }

    public long getPacketsFromClients() {
        return packetsFromClients_.sum();
    }

    public long getPacketsToClients() {
        return packetsToClients_.sum();
    }

    public long getRefused() {
        return refused_.sum();
    }

    public long getTcpFlowsOpened() {
        return tcpFlowsOpened_.sum();
    }

    public long getUdpFlowsOpened() {
        return udpFlowsOpened_.sum();
    }

    public int getTcpFlows() {
        return tcpFlows_;
    }

    public int getUdpFlows() {
        return udpFlows_;
    }

    /* package */ void countPacketFromClient() {
        packetsFromClients_.increment();
    }

    /* package */ void countPacketToClient() {
        packetsToClients_.increment();
    }

    /* package */ void countRefused() {
        refused_.increment();
    }

    /* package */ void countTcpFlowOpened() {
        tcpFlowsOpened_.increment();
    }

    /* package */ void countUdpFlowOpened() {
        udpFlowsOpened_.increment();
    }

    /* package */ void setTcpFlows(
            final int flows) {
        tcpFlows_ = flows;
    }

    /* package */ void setUdpFlows(
            final int flows) {
        udpFlows_ = flows;
    }

}
