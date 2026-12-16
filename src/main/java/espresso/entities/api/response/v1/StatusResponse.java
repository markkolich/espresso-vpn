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

package espresso.entities.api.response.v1;

import espresso.components.config.ConfigSummary;
import espresso.components.vpn.VpnServer;
import espresso.engine.metrics.Activity;

import java.util.List;

public record StatusResponse(
        String version,
        String buildNumber,
        Ike ike) {

    public record Ike(
            String listenAddress,
            String natTraversalListenAddress,
            VpnServer.Stats stats) {

    }

    public record Sas(
            List<VpnServer.SaView> sas) {

    }

    /**
     * How the server is configured, grouped, each setting with where its value came from.
     *
     * <p>{@code sections}: the groups of settings.
     */
    public record Configuration(
            List<ConfigSummary.Section> sections) {

    }

    /**
     * Connection and authentication events, newest first.
     */
    public record Events(
            List<Activity.Event> events) {

    }

    /**
     * Why a request was refused.
     */
    public record Error(
            String error) {

    }

}
