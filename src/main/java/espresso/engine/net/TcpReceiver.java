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

import espresso.engine.loop.BatchedFlush;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.socket.SocketChannel;

import javax.annotation.Nullable;

/**
 * The receiving half of a {@link TcpFlow}, from the client: it accepts only in-order data,
 * writes it to the upstream socket, and advertises as its window the room left in that socket's
 * outbound buffer, so a slow server slows the client instead of filling memory. The client's FIN
 * shuts the socket's output once its data is written.
 *
 * <p>Confined to the event loop.
 */
final class TcpReceiver {

    /**
     * The Window Scale shift Espresso offers (RFC 7323) when the client offers one: windows up to
     * 64 KiB x 2^7 = 8 MiB, enough for a fast download over a long round trip. Without scaling a
     * flow is capped at 64 KiB per round trip: about 12 Mbit/s at 43 ms.
     */
    private static final int OUR_WINDOW_SCALE = 7;

    private final FlowManager stack_;
    private final BufferBudget.Device device_;
    // Our Window Scale shift (RFC 7323); 0 unless the client offered the option.
    private final int ourWindowScale_;
    private final ServerNameReader serverName_;

    // The upstream socket, once connecting.
    private Channel channel_;
    private BatchedFlush writer_;

    private int rcvNxt_;
    private boolean clientFin_;
    private long bytesFromClient_;

    /**
     * Writes of the client's data to the socket not yet done, and when one last was (or the
     * client's FIN came): Netty fails what is still queued on {@code shutdownOutput()} or {@code
     * close()}, flushed or not.
     */
    private int unwritten_;
    private long lastWritten_;

    /* package */ TcpReceiver(
            final FlowManager stack,
            final BufferBudget.Device device,
            final TcpSegment syn) {
        stack_ = stack;
        device_ = device;
        // Our shift is offered only if the client offered the option.
        ourWindowScale_ = syn.windowScale() >= 0 ? OUR_WINDOW_SCALE : 0;
        serverName_ = new ServerNameReader(stack.getMss());
        rcvNxt_ = syn.sequence() + 1;
        // The loop's clock may have any origin: 0 could be later than now.
        lastWritten_ = stack.now();
    }

    /**
     * The upstream socket the client's data goes to, and its writer.
     */
    /* package */ void attach(
            final Channel channel,
            final BatchedFlush writer) {
        channel_ = channel;
        writer_ = writer;
    }

    /* package */ int rcvNxt() {
        return rcvNxt_;
    }

    /**
     * Our Window Scale shift, offered in the SYN-ACK if not 0.
     */
    /* package */ int getOurWindowScale() {
        return ourWindowScale_;
    }

    /**
     * Whether the client's FIN has arrived, after all its data.
     */
    /* package */ boolean isFinReceived() {
        return clientFin_;
    }

    /* package */ long getBytesFromClient() {
        return bytesFromClient_;
    }

    /**
     * The server name from the client's TLS ClientHello, or null if not known.
     */
    @Nullable
    /* package */ String getServerName() {
        return serverName_.getServerName();
    }

    /**
     * Takes in-order data, and a FIN after it, from a client segment. Every segment is answered
     * with an ACK, which the caller sends.
     */
    /* package */ void onData(
            final TcpSegment segment) {
        if (clientFin_) {
            return;
        }

        final byte[] payload = segment.payload();
        // Modulo 2^32, as a long: negating Integer.MIN_VALUE would overflow back to itself, and
        // made a segment 2^31 away look like a FIN for data never received.
        final long offset = segment.sequence() - rcvNxt_;
        if (offset > 0) {
            // Out of order; we only accept in-order data. The duplicate ACK prompts a resend.
            return;
        }

        final long skip = -offset;
        final boolean fin = segment.has(TcpSegment.FIN);
        if (skip > payload.length || (skip == payload.length && !fin)) {
            // Entirely old data.
            return;
        }

        final int fresh = (int) (payload.length - skip);
        final int accepted = Math.min(fresh, window());
        if (accepted > 0) {
            // Counted against the buffer budget, with what the write itself costs, until the
            // socket has written it.
            final long charged = accepted + TcpFlow.WRITE_OVERHEAD;
            stack_.reserveBuffered(device_, charged);
            unwritten_++;
            writer_.write(Unpooled.wrappedBuffer(payload, (int) skip, accepted))
                    .addListener(f -> onWritten(charged));

            rcvNxt_ += accepted;
            bytesFromClient_ += accepted;
            if (!serverName_.isDone()) {
                serverName_.read(payload, (int) skip, accepted);
            }
        }

        if (fin && accepted == fresh) {
            rcvNxt_++;
            clientFin_ = true;
            lastWritten_ = stack_.now();
            if (channel_ instanceof SocketChannel socket && socket.isActive()) {
                // Only once the writes before it are done: shutdownOutput() fails what is still
                // queued, which the client was told had arrived, and the server saw a clean end.
                writer_.write(Unpooled.EMPTY_BUFFER)
                        .addListener(f -> shutdownOutput(socket));
                writer_.flushNow();
            }
        }
    }

    /**
     * Whether every write of the client's data to the socket is done: closing it now loses none.
     */
    /* package */ boolean isWritten() {
        return unwritten_ == 0;
    }

    /**
     * When a write of the client's data to the socket was last done, or the client's FIN came:
     * whether the server is still taking it.
     */
    /* package */ long getLastWritten() {
        return lastWritten_;
    }

    /**
     * Our receive window in bytes: the smaller of what the upstream socket can still queue
     * before it is unwritable, and what is left of the buffer budget for this device.
     */
    /* package */ long receiveRoom() {
        if (channel_ == null || !channel_.isActive() || clientFin_) {
            return clientFin_ ? 0L : TcpFlow.MAX_WINDOW;
        }

        return Math.max(0L, Math.min(channel_.bytesBeforeUnwritable(), stack_.remainingBufferBudget(device_)));
    }

    /**
     * The window field for a (non-SYN) segment: {@link #receiveRoom()} in units of our scale.
     */
    /* package */ int windowField() {
        return (int) Math.min(TcpFlow.MAX_WINDOW, receiveRoom() >> ourWindowScale_);
    }

    private void onWritten(
            final long charged) {
        stack_.releaseBuffered(device_, charged);
        unwritten_--;
        lastWritten_ = stack_.now();
    }

    private static void shutdownOutput(
            final SocketChannel socket) {
        if (socket.isActive()) {
            socket.shutdownOutput();
        }
    }

    /**
     * Our receive window in bytes, as {@link #onData} enforces it.
     */
    private int window() {
        return (int) Math.min(Integer.MAX_VALUE,
                Math.min((long) TcpFlow.MAX_WINDOW << ourWindowScale_, receiveRoom()));
    }

}
