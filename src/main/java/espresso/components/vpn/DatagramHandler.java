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

import io.netty.buffer.ByteBufUtil;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.channel.socket.DatagramPacket;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Hands each datagram one of the {@link VpnDatapath}'s UDP sockets receives to it. Nothing
 * received may take the socket down: a datagram that hits a bug is counted as malformed and
 * dropped.
 */
final class DatagramHandler extends SimpleChannelInboundHandler<DatagramPacket> {

    private static final Logger LOG = LoggerFactory.getLogger(DatagramHandler.class);

    private final VpnDatapath datapath_;
    private final boolean natTraversal_;

    /* package */ DatagramHandler(
            final VpnDatapath datapath,
            final boolean natTraversal) {
        datapath_ = datapath;
        natTraversal_ = natTraversal;
    }

    @Override
    protected void channelRead0(
            final ChannelHandlerContext ctx,
            final DatagramPacket packet) {
        try {
            datapath_.onDatagram(ByteBufUtil.getBytes(packet.content()), packet.sender(), natTraversal_);
        } catch (final RuntimeException e) {
            // Nothing received may take the listener down.
            datapath_.getCounters().countMalformed();
            LOG.warn("Failed to handle datagram from {}", packet.sender(), e);
        }
    }

    @Override
    public void exceptionCaught(
            final ChannelHandlerContext ctx,
            final Throwable cause) {
        LOG.debug("Socket error on {}: {}", ctx.channel().localAddress(), cause.getMessage());
    }

}
