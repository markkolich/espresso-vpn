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

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.core.util.DefaultIndenter;
import com.fasterxml.jackson.core.util.DefaultPrettyPrinter;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.ObjectWriter;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import espresso.engine.metrics.Activity;

import javax.annotation.Nullable;
import java.io.IOException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.Optional;

/**
 * What Espresso keeps across restarts, in one JSON file in {@code espresso.state.dir}: each
 * device's activity (totals, the 24-hour histories, its log and refused packets), the log of
 * unknown identities, and the last 24 hours' peak rates, as of {@link Snapshot#savedAt}.
 * Readable with cat, less or jq, times ISO 8601; {@link Activity.Saved} as Jackson writes
 * it (the same as {@code /api/v1/clients/{id}/activity} writes each device's). Objects are
 * indented; arrays (1,440 minutes each) stay on one line each.
 *
 * <p>Starts with a format name and a version: a file without them, of another version, or larger
 * than {@link #MAX_BYTES}, is refused, and Espresso starts afresh.
 *
 * <p>Written to a temporary file (mode 0600: it holds where each device connected from) and moved
 * into place, so a crash part way never leaves half a file to read; the directory is made, mode
 * 0700, if missing.
 */
public final class StateFile {

    public static final String FILE_NAME = "espresso.state.json";

    /**
     * A file larger than this isn't one Espresso wrote: refused rather than read into memory.
     */
    public static final long MAX_BYTES = 64L * 1024L * 1024L;

    private static final String TEMP_NAME = FILE_NAME + ".tmp";
    private static final String FORMAT = "espresso-state";
    private static final int VERSION = 1;

    private static final JsonInclude.Value LEAVE_OUT_NULLS =
            JsonInclude.Value.construct(JsonInclude.Include.NON_NULL, JsonInclude.Include.NON_NULL);
    private static final ObjectMapper MAPPER = JsonMapper.builder()
            .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS)
            .defaultPropertyInclusion(LEAVE_OUT_NULLS)
            .addModule(new JavaTimeModule())
            .build();
    private static final ObjectWriter WRITER = MAPPER.writer(new DefaultPrettyPrinter()
            .withObjectIndenter(new DefaultIndenter("  ", "\n"))
            .withArrayIndenter(DefaultPrettyPrinter.NopIndenter.instance));

    /**
     * Everything kept, as it was when saved.
     *
     * <p>{@code savedAt}: when, by the wall clock: what's restored is moved on by the time since.
     * {@code activity}: the devices' activity.
     */
    public record Snapshot(
            @Nullable Instant savedAt,
            @Nullable Activity.Saved activity) {

    }

    private record FileJson(
            @Nullable String format,
            int version,
            @Nullable Instant savedAt,
            @Nullable Activity.Saved activity) {

    }

    private StateFile() {
    }

    public static void write(
            final Path dir,
            final Snapshot snapshot) throws IOException {
        final boolean posix = FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
        if (!Files.isDirectory(dir)) {
            if (posix) {
                Files.createDirectories(dir, PosixFilePermissions.asFileAttribute(
                        PosixFilePermissions.fromString("rwx------")));
            } else {
                Files.createDirectories(dir);
            }
        }

        final Path temp = dir.resolve(TEMP_NAME);
        Files.deleteIfExists(temp);
        if (posix) {
            Files.createFile(temp, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        } else {
            Files.createFile(temp);
        }

        final FileJson json = new FileJson(FORMAT, VERSION, snapshot.savedAt(), snapshot.activity());
        Files.write(temp, WRITER.writeValueAsBytes(json), StandardOpenOption.WRITE,
                StandardOpenOption.TRUNCATE_EXISTING);
        Files.move(temp, dir.resolve(FILE_NAME), StandardCopyOption.REPLACE_EXISTING,
                StandardCopyOption.ATOMIC_MOVE);
    }

    /**
     * What was saved in {@code dir}, or empty if nothing was.
     *
     * @throws IOException if there is a file, but not one this Espresso can read
     */
    public static Optional<Snapshot> read(
            final Path dir) throws IOException {
        final Path file = dir.resolve(FILE_NAME);
        if (!Files.isRegularFile(file)) {
            return Optional.empty();
        }

        final long size = Files.size(file);
        if (size > MAX_BYTES) {
            throw new IOException("A state file of " + size + " bytes");
        }

        final FileJson json = MAPPER.readValue(file.toFile(), FileJson.class);
        if (!FORMAT.equals(json.format())) {
            throw new IOException("Not an Espresso state file");
        }

        if (json.version() != VERSION) {
            throw new IOException("A state file of version " + json.version() + ", not " + VERSION);
        }

        if (json.savedAt() == null || json.activity() == null) {
            throw new IOException("A state file with nothing in it");
        }

        return Optional.of(new Snapshot(json.savedAt(), json.activity()));
    }

}
