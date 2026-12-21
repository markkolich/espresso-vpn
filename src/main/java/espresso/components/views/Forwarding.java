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
 * The Forwarding page: the gateway's ports relayed to services on this host or the local
 * network, in the order configured.
 *
 * <p>{@code gateway}: the gateway's address inside the tunnel, e.g. "10.77.0.1".
 * {@code forwards}: the forwards; empty for none.
 */
public record Forwarding(
        String gateway,
        List<Forward> forwards) implements ApiResponse {

    public Forwarding {
        checkNotNull(gateway, "Gateway cannot be null.");
        checkNotNull(forwards, "Forwards cannot be null.");
    }

}
