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

import javax.annotation.Nullable;

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * Packets of one kind a device sent that Espresso didn't relay.
 *
 * <p>{@code when}: when the newest was, e.g. "Nov 28 22:52:48". {@code protocol}: e.g. "UDP".
 * {@code destination}: where they were going, e.g. "224.0.0.251:5353". {@code host}: the
 * destination's name, if the device looked it up; may be empty. {@code reason}: why, e.g.
 * "multicast, which isn't relayed". {@code count}: how many since the server started.
 */
public record Refused(
        String when,
        String protocol,
        String destination,
        @Nullable String host,
        String reason,
        long count) {

    public Refused {
        checkNotNull(when, "When cannot be null.");
        checkNotNull(protocol, "Protocol cannot be null.");
        checkNotNull(destination, "Destination cannot be null.");
        checkNotNull(reason, "Reason cannot be null.");
    }

}
