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
import espresso.engine.metrics.Activity;
import espresso.entities.api.response.ApiResponse;

import java.util.List;

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * The configured clients (ids only; never keys) and where their profiles point.
 *
 * <p>{@code clients}: the configured client ids. {@code serverId}: the server's IKE identity.
 * {@code remoteAddress}: where profiles tell devices to connect.
 */
public record ClientsResponse(
        List<String> clients,
        String serverId,
        String remoteAddress) implements ApiResponse {

    public ClientsResponse {
        checkNotNull(clients, "Clients cannot be null.");
        checkNotNull(serverId, "Server ID cannot be null.");
        checkNotNull(remoteAddress, "Remote address cannot be null.");
    }

    public record Psk(
            String psk) implements ApiResponse {

        public Psk {
            checkNotNull(psk, "PSK cannot be null.");
        }

    }

    /**
     * A client disabled or enabled.
     *
     * <p>{@code id}: the client identity. {@code enabled}: whether it may connect now.
     */
    public record Enabled(
            String id,
            boolean enabled) implements ApiResponse {

        public Enabled {
            checkNotNull(id, "ID cannot be null.");
        }

    }

    /**
     * A client's activity, as is: {@code engine/} knows nothing of API responses.
     */
    public record ClientActivity(
            @JsonValue Activity.ClientSnapshot activity) implements ApiResponse {

        public ClientActivity {
            checkNotNull(activity, "Activity cannot be null.");
        }

    }

}
