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

package espresso.engine.loop;

import io.netty.channel.EventLoop;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.nio.NioIoHandler;
import io.netty.util.concurrent.DefaultThreadFactory;
import io.netty.util.concurrent.ScheduledFuture;

import java.util.concurrent.Callable;
import java.util.concurrent.TimeUnit;

/**
 * Espresso's one event loop: a single-threaded Netty {@link EventLoopGroup}. Every channel (the
 * IKE/ESP UDP sockets and every upstream socket the network stack opens) is registered on it,
 * and every timer runs on it, so IKE SAs, ESP and the network stack are confined to one thread
 * and need no locks.
 */
public final class NettyLoop implements Scheduler {

    private static final long SHUTDOWN_QUIET_MILLIS = 0L;
    private static final long SHUTDOWN_TIMEOUT_MILLIS = 2_000L;

    private final EventLoopGroup group_;
    private final EventLoop loop_;

    public NettyLoop(
            final String threadName) {
        group_ = new MultiThreadIoEventLoopGroup(1, new DefaultThreadFactory(threadName, true),
                NioIoHandler.newFactory());
        loop_ = group_.next();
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
