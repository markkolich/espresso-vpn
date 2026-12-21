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

import espresso.entities.api.response.ApiResponse;

import java.util.List;

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * The overview page.
 *
 * <p>{@code connected}: how many devices are connected right now. {@code uptime}: how long the
 * server has been up. {@code build}: the build running. {@code tiles}: the headline numbers.
 * {@code total}: every device's traffic together, as a chart in {@code totalChart}.
 * {@code totalDown}: traffic to every device in the last 24 hours. {@code totalUp}: traffic
 * from every device in the last 24 hours. {@code devices}: every configured device, connected
 * ones first, each charted in {@code chart}. {@code warnings}: anything that needs attention;
 * empty when everything is fine. {@code events}: the newest events. {@code chart}: each
 * device's chart size. {@code totalChart}: the size of the chart of every device together.
 */
public record Overview(
        long connected,
        String uptime,
        String build,
        List<Tile> tiles,
        Sparkline total,
        String totalDown,
        String totalUp,
        List<Device> devices,
        List<String> warnings,
        List<Event> events,
        Chart chart,
        Chart totalChart) implements ApiResponse {

    public Overview {
        checkNotNull(uptime, "Uptime cannot be null.");
        checkNotNull(build, "Build cannot be null.");
        checkNotNull(tiles, "Tiles cannot be null.");
        checkNotNull(total, "Total cannot be null.");
        checkNotNull(totalDown, "Total down cannot be null.");
        checkNotNull(totalUp, "Total up cannot be null.");
        checkNotNull(devices, "Devices cannot be null.");
        checkNotNull(warnings, "Warnings cannot be null.");
        checkNotNull(events, "Events cannot be null.");
        checkNotNull(chart, "Chart cannot be null.");
        checkNotNull(totalChart, "Total chart cannot be null.");
    }

}
