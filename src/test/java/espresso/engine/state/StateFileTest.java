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

package espresso.engine.state;

import com.google.common.collect.ImmutableList;
import espresso.engine.loop.Scheduler;
import espresso.engine.metrics.Activity;
import espresso.engine.metrics.Protocol;
import espresso.engine.net.Ipv4;
import espresso.engine.net.NetStack;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class StateFileTest {

    private static final Instant SAVED = Instant.parse("2026-11-29T23:00:00Z");

    @Test
    public void readsBackWhatItWroteTest(
            @TempDir final Path dir) throws Exception {
        final StateFile.Snapshot written = snapshot();
        final Path state = dir.resolve("espresso");
        StateFile.write(state, written);
        final StateFile.Snapshot read = StateFile.read(state).orElseThrow();
        assertEquals(SAVED, read.savedAt());
        assertEquals(written.activity(), read.activity());
    }

    @Test
    public void writesJsonToReadWithCatOrJqTest(
            @TempDir final Path dir) throws Exception {
        StateFile.write(dir, snapshot());
        final String json = Files.readString(dir.resolve(StateFile.FILE_NAME));
        assertTrue(json.startsWith("{\n  \"format\" : \"espresso-state\",\n  \"version\" : 1,"), json);
        assertTrue(json.contains("\"savedAt\" : \"2026-11-29T23:00:00Z\""));
        assertTrue(json.contains("\"id\" : \"foo\""));
        assertTrue(json.contains("\"kind\" : \"AUTH_FAILED\""));
    }

    @Test
    public void keepsWhereDevicesConnectedFromToItselfTest(
            @TempDir final Path dir) throws Exception {
        final Path state = dir.resolve("espresso");
        StateFile.write(state, snapshot());
        if (Files.getFileStore(dir).supportsFileAttributeView("posix")) {
            assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(state)));
            assertEquals("rw-------", PosixFilePermissions.toString(
                    Files.getPosixFilePermissions(state.resolve(StateFile.FILE_NAME))));
        }

        StateFile.write(state, snapshot());
        try (var files = Files.list(state)) {
            assertEquals(1L, files.count(), "no temporary file left behind");
        }
    }

    @Test
    public void findsNothingWhereNothingWasSavedTest(
            @TempDir final Path dir) throws Exception {
        assertFalse(StateFile.read(dir).isPresent());
        assertFalse(StateFile.read(dir.resolve("missing")).isPresent());
    }

    @Test
    public void refusesAFileItDidntWriteOrOfAnotherVersionTest(
            @TempDir final Path dir) throws Exception {
        final Path file = dir.resolve(StateFile.FILE_NAME);
        Files.writeString(file, "foobar");
        assertThrows(IOException.class, () -> StateFile.read(dir));
        Files.writeString(file, "{\"format\": \"foobar-state\", \"version\": 1}");
        assertThrows(IOException.class, () -> StateFile.read(dir));

        StateFile.write(dir, snapshot());
        Files.writeString(file, Files.readString(file).replace("\"version\" : 1", "\"version\" : 99"));
        final IOException e = assertThrows(IOException.class, () -> StateFile.read(dir));
        assertTrue(e.getMessage().contains("version 99"), e.getMessage());

        StateFile.write(dir, snapshot());
        final String whole = Files.readString(file);
        Files.writeString(file, whole.substring(0, whole.length() / 2));
        assertThrows(IOException.class, () -> StateFile.read(dir));
    }

    private static StateFile.Snapshot snapshot() {
        final Activity activity = new Activity(ImmutableList.of("foo", "bar"), new Scheduler() {
            @Override
            public Cancellable schedule(
                    final long delayMillis,
                    final Runnable task) {
                throw new UnsupportedOperationException();
            }

            @Override
            public long now() {
                return 1_000L;
            }
        }, () -> SAVED.toEpochMilli());
        activity.received("foo", 100, Protocol.TCP);
        activity.meter("foo").roundTrip(40_000L);
        activity.meter("foo").refused(new NetStack.Refusal("UDP", Ipv4.parse("224.0.0.251"), 5353, null,
                "multicast"));
        activity.authenticationFailed("foo", new InetSocketAddress("192.0.2.7", 4500));
        activity.authenticationFailed("mallory", new InetSocketAddress("192.0.2.8", 500));

        return new StateFile.Snapshot(SAVED, activity.save());
    }

}
