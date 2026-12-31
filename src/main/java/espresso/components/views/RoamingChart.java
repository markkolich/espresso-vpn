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
 * A device page's roaming chart: network switches the tunnel followed (bars up from the middle) and
 * new logins (bars down from it), on one scale.
 *
 * <p>{@code switches}: the path of the bars of network switches. {@code logins}: the path of the
 * bars of new logins. {@code summary}: how many of each, in words. {@code silences}: how long the
 * tunnels those logins replaced had been silent, in words; empty for no logins.
 */
public record RoamingChart(
        String switches,
        String logins,
        String summary,
        String silences) {

    public RoamingChart {
        checkNotNull(switches, "Switches cannot be null.");
        checkNotNull(logins, "Logins cannot be null.");
        checkNotNull(summary, "Summary cannot be null.");
        checkNotNull(silences, "Silences cannot be null.");
    }

}
