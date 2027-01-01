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

package espresso.engine.loop;

import com.google.common.collect.ImmutableList;
import com.google.common.collect.Lists;
import io.netty.bootstrap.Bootstrap;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandler;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelOutboundHandlerAdapter;
import io.netty.channel.ChannelPromise;
import io.netty.channel.unix.Errors.NativeIoException;
import io.netty.channel.unix.SegmentedDatagramPacket;
import io.netty.util.ReferenceCountUtil;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class DatagramBatcherTest {

    private static final InetSocketAddress PHONE = new InetSocketAddress("192.0.2.1", 4500);
    private static final InetSocketAddress LAPTOP = new InetSocketAddress("192.0.2.2", 4500);
    private static final long TIMEOUT_MILLIS = 5_000L;

    /**
     * Linux's errors, negative as Netty gives them.
     */
    private static final int EMSGSIZE = -90;
    private static final int ENETUNREACH = -101;

    @Test
    public void groupsEqualSizesToOneAddressAndEndsOnAShorterOneTest() {
        final List<DatagramBatcher.Datagram> batch = ImmutableList.of(
                datagram(1400, PHONE), datagram(1400, PHONE), datagram(1400, PHONE), datagram(200, PHONE),
                datagram(1400, PHONE),
                datagram(1400, LAPTOP), datagram(1400, LAPTOP),
                datagram(60, PHONE), datagram(1400, PHONE));
        // A run ends on its first shorter datagram, and a longer one cannot follow a shorter one.
        final List<DatagramBatcher.Run> expected = ImmutableList.of(new DatagramBatcher.Run(0, 4),
                new DatagramBatcher.Run(4, 1), new DatagramBatcher.Run(5, 2), new DatagramBatcher.Run(7, 1),
                new DatagramBatcher.Run(8, 1));
        assertEquals(expected, DatagramBatcher.runs(batch, DatagramBatcher.MAX_SEGMENTS,
                DatagramBatcher.MAX_RUN_BYTES, DatagramBatcher.MAX_SEGMENT_BYTES));
    }

    @Test
    public void capsRunsBySegmentsAndBytesTest() {
        final List<DatagramBatcher.Datagram> batch = Lists.newArrayList();
        for (int i = 0; i < 100; i++) {
            batch.add(datagram(1000, PHONE));
        }

        // 64 segments at most.
        assertEquals(ImmutableList.of(new DatagramBatcher.Run(0, 64), new DatagramBatcher.Run(64, 36)),
                DatagramBatcher.runs(batch, 64, 65_000, 1472));
        // And at most the byte cap.
        assertEquals(ImmutableList.of(new DatagramBatcher.Run(0, 10), new DatagramBatcher.Run(10, 10)),
                DatagramBatcher.runs(batch.subList(0, 20), 64, 10_000, 1472));
    }

    @Test
    public void sendsOversizedDatagramsAloneTest() {
        // A large IKE message would need IP fragmentation, which GSO cannot do.
        final List<DatagramBatcher.Datagram> batch = ImmutableList.of(
                datagram(3000, PHONE), datagram(3000, PHONE), datagram(1400, PHONE), datagram(1400, PHONE));
        final List<DatagramBatcher.Run> expected = ImmutableList.of(new DatagramBatcher.Run(0, 1),
                new DatagramBatcher.Run(1, 1), new DatagramBatcher.Run(2, 2));
        assertEquals(expected, DatagramBatcher.runs(batch, 64, 65_000, 1472));
    }

    /**
     * On a real loop and loopback sockets: everything arrives, intact and in order, to the right
     * place; with UDP GSO (Linux, epoll) the runs go as GSO sends.
     */
    @Test
    public void deliversEveryDatagramInOrderTest() throws Exception {
        final NettyLoop loop = new NettyLoop("test-batcher", true);
        try (DatagramSocket first = receiver(); DatagramSocket second = receiver()) {
            final Channel channel = bind(loop, new ChannelInboundHandlerAdapter());
            final DatagramBatcher batcher = new DatagramBatcher(channel, loop.isUdpGsoSupported());
            final InetSocketAddress toFirst = (InetSocketAddress) first.getLocalSocketAddress();
            final InetSocketAddress toSecond = (InetSocketAddress) second.getLocalSocketAddress();

            final List<byte[]> forFirst = Lists.newArrayList();
            final List<byte[]> forSecond = Lists.newArrayList();
            loop.call(() -> {
                for (int i = 0; i < 40; i++) {
                    forFirst.add(numbered(i, 1400));
                    batcher.send(forFirst.get(forFirst.size() - 1), toFirst);
                }

                forFirst.add(numbered(40, 90));
                batcher.send(forFirst.get(40), toFirst);
                for (int i = 0; i < 5; i++) {
                    forSecond.add(numbered(100 + i, 1200));
                    batcher.send(forSecond.get(i), toSecond);
                }

                return null;
            }, TIMEOUT_MILLIS);

            for (final byte[] expected : forFirst) {
                assertArrayEquals(expected, receive(first));
            }

            for (final byte[] expected : forSecond) {
                assertArrayEquals(expected, receive(second));
            }

            // One run to each receiver.
            assertEquals(loop.isUdpGsoSupported() ? new DatagramBatcher.GsoStats(2L, 46L, 0L)
                    : new DatagramBatcher.GsoStats(0L, 0L, 0L), loop.call(batcher::getGsoStats, TIMEOUT_MILLIS));

            channel.close().sync();
        } finally {
            loop.shutdown();
        }
    }

    /**
     * The kernel refuses a whole run on a path it knows takes smaller packets: lost, a download
     * stalled for as long as it remembered. Its datagrams go again singly, and so does what
     * follows to that address, while another's runs go on. The refusals are a handler's here, so
     * this needs neither epoll nor such a path.
     */
    @Test
    public void sendsARefusedRunAgainSinglyTest() throws Exception {
        final NettyLoop loop = new NettyLoop("test-batcher-refused", true);
        try (DatagramSocket narrow = receiver()) {
            final RunRefuser refuser = new RunRefuser((InetSocketAddress) narrow.getLocalSocketAddress(),
                    EMSGSIZE);
            final Channel channel = bind(loop, refuser);
            final DatagramBatcher batcher = new DatagramBatcher(channel, true);
            final List<byte[]> sent = Lists.newArrayList();
            // Two tasks: the second's datagrams find the address paused.
            for (int burst = 0; burst < 2; burst++) {
                final int first = burst * 10;
                loop.call(() -> {
                    for (int i = first; i < first + 10; i++) {
                        sent.add(numbered(i, 1400));
                        batcher.send(sent.get(i), refuser.narrow_);
                    }

                    for (int i = 0; i < 5; i++) {
                        batcher.send(numbered(i, 1400), LAPTOP);
                    }

                    return null;
                }, TIMEOUT_MILLIS);
            }

            for (final byte[] expected : sent) {
                assertArrayEquals(expected, receive(narrow));
            }

            assertEquals(new DatagramBatcher.GsoStats(2L, 10L, 1L), loop.call(batcher::getGsoStats, TIMEOUT_MILLIS),
                    "one run refused, none tried after it, and the other address's two sent");

            channel.close().sync();
        } finally {
            loop.shutdown();
        }
    }

    /**
     * A run that failed for a reason that isn't GSO's is dropped and not counted as refused, and the
     * next still goes as a run: one by one, its datagrams would only each fail as well.
     */
    @Test
    public void dropsRunThatFailedForAnotherReasonTest() throws Exception {
        final NettyLoop loop = new NettyLoop("test-batcher-failed", true);
        try (DatagramSocket unreachable = receiver()) {
            final RunRefuser refuser = new RunRefuser((InetSocketAddress) unreachable.getLocalSocketAddress(),
                    ENETUNREACH);
            final Channel channel = bind(loop, refuser);
            final DatagramBatcher batcher = new DatagramBatcher(channel, true);
            for (int burst = 0; burst < 2; burst++) {
                loop.call(() -> {
                    for (int i = 0; i < 10; i++) {
                        batcher.send(numbered(i, 1400), refuser.narrow_);
                    }

                    return null;
                }, TIMEOUT_MILLIS);
            }

            // On its own, so sent singly: the first to arrive if nothing of the runs was sent.
            final byte[] last = numbered(99, 1400);
            loop.call(() -> {
                batcher.send(last, refuser.narrow_);
                return null;
            }, TIMEOUT_MILLIS);
            assertArrayEquals(last, receive(unreachable));
            assertEquals(new DatagramBatcher.GsoStats(0L, 0L, 0L), loop.call(batcher::getGsoStats, TIMEOUT_MILLIS));

            channel.close().sync();
        } finally {
            loop.shutdown();
        }
    }

    /**
     * Refuses the runs sent to one address, and takes (without sending) what goes to any other.
     */
    private static final class RunRefuser extends ChannelOutboundHandlerAdapter {

        private final InetSocketAddress narrow_;
        private final NativeIoException failure_;

        private RunRefuser(
                final InetSocketAddress narrow,
                final int error) {
            // Mocked: constructing one needs Netty's native library, for the error's text.
            failure_ = Mockito.mock(NativeIoException.class);
            Mockito.when(failure_.expectedErr()).thenReturn(error);

            narrow_ = narrow;
        }

        @Override
        public void write(
                final ChannelHandlerContext ctx,
                final Object message,
                final ChannelPromise promise) {
            final InetSocketAddress to = ((io.netty.channel.socket.DatagramPacket) message).recipient();
            if (!to.equals(narrow_)) {
                ReferenceCountUtil.release(message);
                promise.trySuccess();
            } else if (message instanceof SegmentedDatagramPacket) {
                ReferenceCountUtil.release(message);
                promise.tryFailure(failure_);
            } else {
                ctx.write(message, promise);
            }
        }

    }

    private static Channel bind(
            final NettyLoop loop,
            final ChannelHandler handler) throws Exception {
        return new Bootstrap()
                .group(loop.getGroup())
                .channel(loop.getDatagramChannel())
                .handler(handler)
                .bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0))
                .sync()
                .channel();
    }

    private static DatagramBatcher.Datagram datagram(
            final int length,
            final InetSocketAddress to) {
        return new DatagramBatcher.Datagram(new byte[length], to);
    }

    private static byte[] numbered(
            final int number,
            final int length) {
        final byte[] data = new byte[length];
        Arrays.fill(data, (byte) number);

        return data;
    }

    private static DatagramSocket receiver() throws Exception {
        final DatagramSocket socket = new DatagramSocket(0, InetAddress.getLoopbackAddress());
        socket.setSoTimeout((int) TIMEOUT_MILLIS);
        socket.setReceiveBufferSize(1024 * 1024);

        return socket;
    }

    private static byte[] receive(
            final DatagramSocket socket) throws Exception {
        final DatagramPacket packet = new DatagramPacket(new byte[2048], 2048);
        socket.receive(packet);
        assertTrue(packet.getLength() > 0);

        return Arrays.copyOf(packet.getData(), packet.getLength());
    }

}
