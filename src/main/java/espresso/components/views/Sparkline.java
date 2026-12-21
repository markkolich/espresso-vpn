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

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * Two polylines, traffic to and from a device, for an inline SVG in a {@link Chart}'s
 * viewBox.
 *
 * <p>{@code down}: the points of the line for traffic to the device. {@code up}: the points of
 * the line for traffic from it. {@code latency}: the path of the line of latency to the device,
 * broken where nothing was measured; empty for none. {@code internet}: the path of the line of
 * latency to the internet, on the same scale as {@code latency} (its own, not the traffic's);
 * empty for none. {@code summary}: the totals and peak, in words. {@code peak}: the busiest
 * minute's average rate, either way, e.g. "74.3 Mbit/s", or empty if there was no traffic.
 */
public record Sparkline(
        String down,
        String up,
        String latency,
        String internet,
        String summary,
        String peak) {

    public Sparkline {
        checkNotNull(down, "Down cannot be null.");
        checkNotNull(up, "Up cannot be null.");
        checkNotNull(latency, "Latency cannot be null.");
        checkNotNull(internet, "Internet cannot be null.");
        checkNotNull(summary, "Summary cannot be null.");
        checkNotNull(peak, "Peak cannot be null.");
    }

}
