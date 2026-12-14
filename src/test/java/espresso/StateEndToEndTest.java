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

package espresso;

import com.google.common.collect.ImmutableMap;
import espresso.engine.metrics.Activity;
import espresso.engine.state.StateFile;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Comparator;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * With {@code espresso.state.dir} set, the devices' activity is saved there every
 * {@code espresso.state.save-interval}: what a restart then reads back
 * ({@code ActivityTest} covers putting it back).
 */
public final class StateEndToEndTest extends AbstractEndToEndTest {

    private Path stateDir_;

    public StateEndToEndTest() {
        super("espresso-test.conf");
    }

    @Override
    protected Map<String, String> systemProperties() throws Exception {
        stateDir_ = Files.createTempDirectory("espresso-state-").resolve("espresso");
        return ImmutableMap.of(
                "espresso.state.dir", stateDir_.toString(),
                "espresso.state.save-interval", "200ms");
    }

    @AfterAll
    public void deleteStateDir() throws Exception {
        try (Stream<Path> paths = Files.walk(stateDir_.getParent())) {
            paths.sorted(Comparator.reverseOrder()).forEach(path -> path.toFile().delete());
        }
    }

    @Test
    public void savesEachDevicesActivityTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("alice", "alice-test-key-0123456789abcdef");
            ping(phone, 7);
        }

        // Saved every 200 ms: wait for a save made after the connection.
        final Path file = stateDir_.resolve(StateFile.FILE_NAME);
        Activity.ClientSnapshot alice = null;
        final long deadline = System.nanoTime() + 5_000_000_000L;
        while (System.nanoTime() < deadline) {
            if (Files.isRegularFile(file)) {
                alice = StateFile.read(stateDir_).orElseThrow().activity().clients().stream()
                        .filter(c -> "alice".equals(c.id()))
                        .findFirst()
                        .orElseThrow();
                if (alice.connections() >= 1L && alice.bytesReceived() > 0L) {
                    break;
                }
            }

            Thread.sleep(50L);
        }

        assertTrue(alice != null && alice.connections() >= 1L, "alice's connection saved");
        assertTrue(alice.bytesReceived() > 0L, "and her ping");
        if (Files.getFileStore(stateDir_).supportsFileAttributeView("posix")) {
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
        }
    }

}
