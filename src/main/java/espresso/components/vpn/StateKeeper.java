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

package espresso.components.vpn;

import com.google.common.util.concurrent.ThreadFactoryBuilder;
import espresso.engine.loop.NettyLoop;
import espresso.engine.metrics.Activity;
import espresso.engine.metrics.TrafficHistory;
import espresso.engine.state.StateFile;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Keeps the devices' activity across restarts, with {@code espresso.state.dir} set: puts back
 * what was kept when Espresso starts, saves it every {@code espresso.state.save-interval}, and
 * once more when Espresso stops. Without the directory, it keeps nothing.
 */
final class StateKeeper {

    private static final Logger LOG = LoggerFactory.getLogger(StateKeeper.class);

    private static final long CALL_TIMEOUT_MILLIS = VpnServer.CALL_TIMEOUT_MILLIS;

    private final NettyLoop loop_;
    private final Activity activity_;
    private final Path stateDir_;
    private final ScheduledExecutorService stateSaver_;

    /* package */ StateKeeper(
            final NettyLoop loop,
            final Activity activity,
            final Path stateDir) {
        loop_ = loop;
        activity_ = activity;
        stateDir_ = stateDir;
        stateSaver_ = Executors.newSingleThreadScheduledExecutor(new ThreadFactoryBuilder()
                .setNameFormat("espresso-state")
                .setDaemon(true)
                .build());
    }

    /**
     * Puts back the devices' activity, if kept, moved on by the time since it was saved. Anything
     * wrong with what was kept, and Espresso starts afresh.
     */
    /* package */ void restore() {
        if (stateDir_ == null) {
            return;
        }

        final long started = System.nanoTime();
        try {
            final Optional<StateFile.Snapshot> saved = StateFile.read(stateDir_);
            if (saved.isEmpty()) {
                LOG.info("Nothing kept in {}: starting afresh", stateDir_);
                return;
            }

            final StateFile.Snapshot state = saved.get();
            final Instant now = Instant.now();
            final long savedAtMillis = state.savedAt().toEpochMilli();
            final long downMillis = Math.max(0L, now.toEpochMilli() - savedAtMillis);
            final long elapsedMinutes = Math.max(0L, Math.floorDiv(now.toEpochMilli(), TrafficHistory.BUCKET_MILLIS)
                    - Math.floorDiv(savedAtMillis, TrafficHistory.BUCKET_MILLIS));
            final int devices = loop_.call(() -> activity_.restore(state.activity(), elapsedMinutes),
                    CALL_TIMEOUT_MILLIS);
            final String kept = String.format(Locale.US, "%.1f s", downMillis / 1_000.0);
            LOG.info("Restored {} device(s)' activity and the last 24 hours from {}, kept {} ago, in {} ms", devices,
                    stateDir_, kept, TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started));
        } catch (final Exception e) {
            LOG.warn("Couldn't restore what was kept in {} ({}): starting afresh", stateDir_, e.toString());
        }
    }

    /**
     * Saves every {@code saveInterval} from now on, if the activity is kept.
     */
    /* package */ void start(
            final Duration saveInterval) {
        if (stateDir_ != null) {
            final long every = saveInterval.toMillis();
            stateSaver_.scheduleWithFixedDelay(this::save, every, every, TimeUnit.MILLISECONDS);
        }
    }

    /**
     * Lets a save under way finish, then saves what's there now.
     */
    /* package */ void stop() throws InterruptedException {
        stateSaver_.shutdown();
        stateSaver_.awaitTermination(CALL_TIMEOUT_MILLIS, TimeUnit.MILLISECONDS);
        save();
    }

    /* package */ void shutdownNow() {
        stateSaver_.shutdownNow();
    }

    /**
     * Saves the devices' activity, if it's kept: copied on the event loop, written here.
     */
    private synchronized void save() {
        if (stateDir_ == null) {
            return;
        }

        try {
            final Activity.Saved activity = loop_.call(activity_::save, CALL_TIMEOUT_MILLIS);
            StateFile.write(stateDir_, new StateFile.Snapshot(Instant.now(), activity));
        } catch (final Exception e) {
            LOG.warn("Couldn't save to {}: {}", stateDir_, e.toString());
        }
    }

}
