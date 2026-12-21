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

package espresso.components.views;

import com.google.common.net.InetAddresses;

import java.net.InetSocketAddress;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.OptionalLong;

/**
 * How the status pages, and the JSON of their views, show numbers: bytes in binary units, rates
 * in bits per second as network speeds are given, round trips in milliseconds, durations, shares
 * and addresses.
 */
public final class Formats {

    private static final double MICROS_PER_MILLI = 1_000.0;
    private static final double ONE_DECIMAL_BELOW_MILLIS = 10.0;
    private static final double BITS_PER_BYTE = 8.0;
    private static final double SECONDS_PER_MINUTE = 60.0;
    private static final double KILO = 1_000.0;
    private static final double MEGA = 1_000_000.0;
    private static final long KIB = 1024L;
    private static final String[] UNITS = {"B", "KiB", "MiB", "GiB", "TiB"};
    /* package */ static final double PERCENT = 100.0;
    private static final double ONE_DECIMAL_BELOW_PERCENT = 10.0;
    private static final double TRACE_PERCENT = 0.1;
    private static final DateTimeFormatter EVENT_TIME = DateTimeFormatter.ofPattern("MMM d HH:mm:ss", Locale.US)
            .withZone(ZoneId.systemDefault());

    private Formats() {
    }

    /**
     * When an event happened, by the server's clock, e.g. "Nov 28 22:52:48".
     */
    /* package */ static String eventTime(
            final Instant time) {
        return EVENT_TIME.format(time);
    }

    /**
     * A rate in bits per second as a number and its unit, as network speeds are given:
     * {"74.3", "Mbit/s"}, {"512", "kbit/s"}, {"0", "bit/s"}.
     */
    /* package */ static String[] bitRate(
            final long bitsPerSecond) {
        if (bitsPerSecond >= MEGA) {
            return new String[] {String.format(Locale.US, "%.1f", bitsPerSecond / MEGA), "Mbit/s"};
        }

        if (bitsPerSecond >= KILO) {
            return new String[] {String.format(Locale.US, "%.0f", bitsPerSecond / KILO), "kbit/s"};
        }

        return new String[] {String.valueOf(bitsPerSecond), "bit/s"};
    }

    /**
     * A share as a percentage: "0%", "<0.1%", "0.4%", "12%".
     */
    /* package */ static String percent(
            final double fraction) {
        final double percent = fraction * PERCENT;
        if (percent <= 0.0) {
            return "0%";
        }

        if (percent < TRACE_PERCENT) {
            return "<0.1%";
        }

        return String.format(Locale.US, percent < ONE_DECIMAL_BELOW_PERCENT ? "%.1f%%" : "%.0f%%", percent);
    }

    /**
     * A round trip in milliseconds: one decimal below 10 ms, as Wi-Fi at home is, else whole.
     */
    /* package */ static String milliseconds(
            final long micros) {
        final double millis = micros / MICROS_PER_MILLI;
        return String.format(Locale.US, millis < ONE_DECIMAL_BELOW_MILLIS ? "%.1f ms" : "%.0f ms", millis);
    }

    /**
     * As {@link #milliseconds(long)}, or empty for nothing measured.
     */
    /* package */ static String milliseconds(
            final OptionalLong micros) {
        return micros.isPresent() ? milliseconds(micros.getAsLong()) : "";
    }

    /**
     * The average rate of {@code bytes} over {@code minutes}, in bits per second as network speeds
     * are given: "74.3 Mbit/s", "512 kbit/s".
     */
    /* package */ static String rate(
            final long bytes,
            final long minutes) {
        final double bitsPerSecond = bytes * BITS_PER_BYTE / (minutes * SECONDS_PER_MINUTE);
        if (bitsPerSecond >= MEGA) {
            return String.format(Locale.US, "%.1f Mbit/s", bitsPerSecond / MEGA);
        }

        if (bitsPerSecond >= KILO) {
            return String.format(Locale.US, "%.0f kbit/s", bitsPerSecond / KILO);
        }

        return String.format(Locale.US, "%.0f bit/s", bitsPerSecond);
    }

    /* package */ static String peer(
            final String peer) {
        return peer.startsWith("/") ? peer.substring(1) : peer;
    }

    /**
     * {@code host:port}, without {@link InetSocketAddress#toString()}'s leading slash.
     */
    /* package */ static String address(
            final InetSocketAddress address) {
        final String host = address.getAddress() != null
                ? InetAddresses.toAddrString(address.getAddress()) : address.getHostString();
        return (host.contains(":") ? "[" + host + "]" : host) + ":" + address.getPort();
    }

    /* package */ static String bytes(
            final long bytes) {
        double value = bytes;
        int unit = 0;
        while (value >= KIB && unit < UNITS.length - 1) {
            value /= KIB;
            unit++;
        }

        return unit == 0 ? bytes + " B" : String.format(Locale.US, "%.1f %s", value, UNITS[unit]);
    }

    /* package */ static String duration(
            final Duration duration) {
        final long seconds = Math.max(0L, duration.getSeconds());
        final long days = seconds / 86_400L;
        final long hours = (seconds % 86_400L) / 3_600L;
        final long minutes = (seconds % 3_600L) / 60L;
        final long secs = seconds % 60L;
        if (days > 0) {
            return String.format(Locale.US, "%dd %02dh %02dm", days, hours, minutes);
        }

        if (hours > 0) {
            return String.format(Locale.US, "%dh %02dm", hours, minutes);
        }

        if (minutes > 0) {
            return String.format(Locale.US, "%dm %02ds", minutes, secs);
        }

        return secs + "s";
    }

}
