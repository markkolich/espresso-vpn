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

import java.util.List;

/**
 * The configured clients (ids only; never keys) and where their profiles point.
 *
 * <p>{@code clients}: the configured client ids. {@code serverId}: the server's IKE identity.
 * {@code remoteAddress}: where profiles tell devices to connect.
 */
public record ClientsResponse(
        List<String> clients,
        String serverId,
        String remoteAddress) {

    public record Psk(
            String psk) {

    }

    /**
     * A client disabled or enabled.
     *
     * <p>{@code id}: the client identity. {@code enabled}: whether it may connect now.
     */
    public record Enabled(
            String id,
            boolean enabled) {

    }

    public record Error(
            String error) {

    }

}
