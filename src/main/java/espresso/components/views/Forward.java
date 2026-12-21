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
 * One of the gateway's forwards on the Forwarding page.
 *
 * <p>{@code name}: what it's called, or where it goes when it has no name. {@code gateway}:
 * where devices on the VPN connect, e.g. "10.77.0.1:8081". {@code to}: where it goes, e.g.
 * "127.0.0.1:8081". {@code link}: a link to open it, e.g. "http://10.77.0.1:8081/" (https://
 * for a forward to TLS), when it has a path; null otherwise. {@code devices}: the devices it's
 * for, e.g. "Every device". {@code open}: its connections open now. {@code opened}: its
 * connections since startup. {@code refused}: connections to it refused since startup, from
 * devices it isn't for.
 */
public record Forward(
        @Nullable String name,
        String gateway,
        String to,
        @Nullable String link,
        String devices,
        String open,
        String opened,
        String refused) {

    public Forward {
        checkNotNull(gateway, "Gateway cannot be null.");
        checkNotNull(to, "To cannot be null.");
        checkNotNull(devices, "Devices cannot be null.");
        checkNotNull(open, "Open cannot be null.");
        checkNotNull(opened, "Opened cannot be null.");
        checkNotNull(refused, "Refused cannot be null.");
    }

}
