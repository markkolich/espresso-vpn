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
 * One device's page.
 *
 * <p>{@code device}: the device, its traffic charted in {@code chart}. {@code packets}: packets
 * down and up since startup, e.g. "1200 / 900". {@code sas}: its IKE SAs right now.
 * {@code loss}: its retransmissions, charted in {@code strip}. {@code connections}: its TCP
 * connections, charted in {@code strip}. {@code roaming}: its network switches and new logins,
 * charted in {@code strip}. {@code openConnections}: its connections open right
 * now. {@code events}: its log, newest first. {@code chart}: the size of its traffic chart.
 * {@code strip}: the size of its retransmission, connection and roaming charts.
 */
public record DeviceDetail(
        Device device,
        String packets,
        List<Sa> sas,
        LossChart loss,
        ConnectionsChart connections,
        RoamingChart roaming,
        OpenConnections openConnections,
        List<Event> events,
        Chart chart,
        Chart strip) implements ApiResponse {

    public DeviceDetail {
        checkNotNull(device, "Device cannot be null.");
        checkNotNull(packets, "Packets cannot be null.");
        checkNotNull(sas, "Sas cannot be null.");
        checkNotNull(loss, "Loss cannot be null.");
        checkNotNull(connections, "Connections cannot be null.");
        checkNotNull(roaming, "Roaming cannot be null.");
        checkNotNull(openConnections, "Open connections cannot be null.");
        checkNotNull(events, "Events cannot be null.");
        checkNotNull(chart, "Chart cannot be null.");
        checkNotNull(strip, "Strip cannot be null.");
    }

}
