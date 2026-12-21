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
 * A device's open connections right now.
 *
 * <p>{@code connected}: whether the device is connected. {@code summary}: how many, of what, in
 * words. {@code connections}: the connections, busiest (most data either way) first.
 * {@code refused}: the packets it sent that weren't relayed, newest first.
 */
public record OpenConnections(
        boolean connected,
        String summary,
        List<Connection> connections,
        List<Refused> refused) implements ApiResponse {

    public OpenConnections {
        checkNotNull(summary, "Summary cannot be null.");
        checkNotNull(connections, "Connections cannot be null.");
        checkNotNull(refused, "Refused cannot be null.");
    }

}
