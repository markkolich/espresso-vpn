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

package espresso.engine.net;

/**
 * The segments a {@link TcpFlow} sends its client: from the flow's remote address and port to
 * the client's, each acknowledging what its {@link TcpReceiver} has taken in and advertising the
 * receiver's window.
 *
 * <p>Confined to the event loop.
 */
final class ClientSegments {

    private final FlowManager stack_;
    private final FlowKey key_;
    private final TcpReceiver receiver_;
    // The addresses and ports of every segment sent to the client but the SYN-ACK.
    private final TcpSegment.Template toClient_;

    /* package */ ClientSegments(
            final FlowManager stack,
            final FlowKey key,
            final TcpReceiver receiver) {
        stack_ = stack;
        key_ = key;
        receiver_ = receiver;
        toClient_ = new TcpSegment.Template(key.remoteIp(), key.remotePort(), key.clientIp(), key.clientPort(), -1, -1);
    }

    /**
     * Sends a segment with {@code flags} at sequence number {@code seq}, carrying {@code payload}.
     */
    /* package */ void send(
            final int seq,
            final int flags,
            final byte[] payload) {
        stack_.toClient(key_.clientIp(), TcpSegment.build(toClient_, seq, receiver_.rcvNxt(), flags,
                receiver_.windowField(), payload, stack_.nextIpId()));
    }

    /**
     * Sends {@code length} bytes of data at sequence number {@code seq}, written straight into the
     * packet by {@code payload}: no intermediate copy.
     */
    /* package */ void sendData(
            final int seq,
            final int length,
            final TcpSegment.PayloadWriter payload) {
        stack_.toClient(key_.clientIp(), TcpSegment.build(toClient_, seq, receiver_.rcvNxt(),
                TcpSegment.ACK | TcpSegment.PSH, receiver_.windowField(), length, payload, stack_.nextIpId()));
    }

    /**
     * Sends the SYN-ACK, with our initial sequence number {@code iss}.
     */
    /* package */ void sendSynAck(
            final int iss) {
        // The SYN-ACK's own window is unscaled; it offers our shift if the client offered one.
        final int window = (int) Math.min(TcpFlow.MAX_WINDOW, receiver_.receiveRoom());
        final int ourWindowScale = receiver_.getOurWindowScale();
        final TcpSegment.Template synAck = new TcpSegment.Template(key_.remoteIp(), key_.remotePort(),
                key_.clientIp(), key_.clientPort(), stack_.getMss(), ourWindowScale > 0 ? ourWindowScale : -1);
        stack_.toClient(key_.clientIp(), TcpSegment.build(synAck, iss, receiver_.rcvNxt(),
                TcpSegment.SYN | TcpSegment.ACK, window, 0, null, stack_.nextIpId()));
    }

}
