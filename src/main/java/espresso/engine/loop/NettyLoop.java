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

import io.netty.channel.EventLoop;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.IoHandlerFactory;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.epoll.Epoll;
import io.netty.channel.epoll.EpollDatagramChannel;
import io.netty.channel.epoll.EpollIoHandler;
import io.netty.channel.epoll.EpollSocketChannel;
import io.netty.channel.nio.NioIoHandler;
import io.netty.channel.socket.DatagramChannel;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioDatagramChannel;
import io.netty.channel.socket.nio.NioSocketChannel;
import io.netty.util.concurrent.DefaultThreadFactory;
import io.netty.util.concurrent.Future;
import io.netty.util.concurrent.ScheduledFuture;

import java.util.concurrent.Callable;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/**
 * Espresso's one event loop: a single-threaded Netty {@link EventLoopGroup}. Every channel (the
 * IKE/ESP UDP sockets and every upstream socket the network stack opens) is registered on it,
 * and every timer runs on it, so IKE SAs, ESP and the network stack are confined to one thread
 * and need no locks.
 *
 * <p>On 64-bit Linux it uses Netty's native epoll transport, whose datagram channel sends every
 * datagram queued between flushes in one {@code sendmmsg}; elsewhere (macOS, or a 32-bit JVM,
 * for which Netty ships no epoll), or when {@code nativeTransport} is off, it uses NIO. Channels
 * must be of the loop's transport: {@link #getDatagramChannel()} and {@link #getSocketChannel()}.
 */
public final class NettyLoop implements Scheduler {

    private static final long SHUTDOWN_QUIET_MILLIS = 0L;
    private static final long SHUTDOWN_TIMEOUT_MILLIS = 2_000L;

    private final boolean epoll_;
    private final EventLoopGroup group_;
    private final EventLoop loop_;

    /**
     * Starts the loop's one thread.
     *
     * <p>{@code threadName}: the loop thread's name. {@code nativeTransport}: whether to use epoll
     * where it is available.
     */
    public NettyLoop(
            final String threadName,
            final boolean nativeTransport) {
        epoll_ = nativeTransport && Epoll.isAvailable();
        final IoHandlerFactory io = epoll_ ? EpollIoHandler.newFactory() : NioIoHandler.newFactory();
        group_ = new MultiThreadIoEventLoopGroup(1, new DefaultThreadFactory(threadName, true), io);
        loop_ = group_.next();
    }

    /**
     * "epoll" or "nio".
     */
    public String getTransport() {
        return epoll_ ? "epoll" : "nio";
    }

    /**
     * Whether the loop runs on epoll, so datagram channels can receive with {@code recvmmsg}.
     */
    public boolean isNativeTransport() {
        return epoll_;
    }

    /**
     * Whether datagram channels can send with UDP GSO: epoll, on a kernel with UDP_SEGMENT.
     */
    public boolean isUdpGsoSupported() {
        return epoll_ && EpollDatagramChannel.isSegmentedDatagramPacketSupported();
    }

    /**
     * Why epoll is not available here, for the log; null when it is.
     */
    public static Throwable getNativeTransportUnavailability() {
        return Epoll.unavailabilityCause();
    }

    public Class<? extends DatagramChannel> getDatagramChannel() {
        return epoll_ ? EpollDatagramChannel.class : NioDatagramChannel.class;
    }

    public Class<? extends SocketChannel> getSocketChannel() {
        return epoll_ ? EpollSocketChannel.class : NioSocketChannel.class;
    }

    public EventLoopGroup getGroup() {
        return group_;
    }

    public EventLoop getLoop() {
        return loop_;
    }

    public boolean inEventLoop() {
        return loop_.inEventLoop();
    }

    @Override
    public Cancellable schedule(
            final long delayMillis,
            final Runnable task) {
        final ScheduledFuture<?> future = loop_.schedule(task, Math.max(0L, delayMillis), TimeUnit.MILLISECONDS);
        return () -> future.cancel(false);
    }

    @Override
    public long now() {
        return TimeUnit.NANOSECONDS.toMillis(System.nanoTime());
    }

    public void execute(
            final Runnable task) {
        loop_.execute(task);
    }

    /**
     * Runs {@code listener} on the loop once {@code future} completes. Listen to a bootstrap's
     * {@code connect} or {@code bind} only through this: when the socket can't even be created
     * (out of file descriptors), Netty fails the future on its global executor's thread, not on
     * the loop, and runs plain listeners there, racing everything confined to the loop (sealing
     * ESP among it: two packets could share a GCM nonce).
     */
    public <F extends Future<?>> void onLoop(
            final F future,
            final Consumer<F> listener) {
        future.addListener(f -> {
            if (loop_.inEventLoop()) {
                listener.accept(future);
            } else {
                loop_.execute(() -> listener.accept(future));
            }
        });
    }

    /**
     * Runs {@code task} on the loop and waits for its result: how other threads (the HTTP API)
     * read loop state consistently.
     */
    public <T> T call(
            final Callable<T> task,
            final long timeoutMillis) throws Exception {
        return loop_.submit(task).get(timeoutMillis, TimeUnit.MILLISECONDS);
    }

    public void shutdown() {
        group_.shutdownGracefully(SHUTDOWN_QUIET_MILLIS, SHUTDOWN_TIMEOUT_MILLIS, TimeUnit.MILLISECONDS)
                .syncUninterruptibly();
    }

}
