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

package espresso.entities.api.response.v1;

import com.fasterxml.jackson.annotation.JsonValue;
import espresso.components.config.ConfigSummary;
import espresso.components.vpn.SaView;
import espresso.components.vpn.VpnServer;
import espresso.engine.metrics.Activity;
import espresso.engine.metrics.ThroughputMeter;
import espresso.entities.api.response.ApiResponse;

import java.util.List;

import static com.google.common.base.Preconditions.checkNotNull;

public record StatusResponse(
        String version,
        String buildNumber,
        Ike ike) implements ApiResponse {

    public StatusResponse {
        checkNotNull(version, "Version cannot be null.");
        checkNotNull(buildNumber, "Build number cannot be null.");
        checkNotNull(ike, "IKE cannot be null.");
    }

    public record Ike(
            String listenAddress,
            String natTraversalListenAddress,
            VpnServer.Stats stats) {

        public Ike {
            checkNotNull(listenAddress, "Listen address cannot be null.");
            checkNotNull(natTraversalListenAddress, "NAT traversal listen address cannot be null.");
            checkNotNull(stats, "Stats cannot be null.");
        }

    }

    public record Sas(
            List<SaView> sas) implements ApiResponse {

        public Sas {
            checkNotNull(sas, "Sas cannot be null.");
        }

    }

    /**
     * How the server is configured, grouped, each setting with where its value came from.
     *
     * <p>{@code sections}: the groups of settings.
     */
    public record Configuration(
            List<ConfigSummary.Section> sections) implements ApiResponse {

        public Configuration {
            checkNotNull(sections, "Sections cannot be null.");
        }

    }

    /**
     * Connection and authentication events, newest first.
     */
    public record Events(
            List<Activity.Event> events) implements ApiResponse {

        public Events {
            checkNotNull(events, "Events cannot be null.");
        }

    }

    /**
     * The live throughput, as is: {@code engine/} knows nothing of API responses.
     */
    public record Throughput(
            @JsonValue ThroughputMeter.Live live) implements ApiResponse {

        public Throughput {
            checkNotNull(live, "Live cannot be null.");
        }

    }

    /**
     * Why a request was refused.
     */
    public record Error(
            String error) implements ApiResponse {

        public Error {
            checkNotNull(error, "Error cannot be null.");
        }

    }

}
