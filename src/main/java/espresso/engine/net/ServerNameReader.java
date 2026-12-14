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

package espresso.engine.net;

import javax.annotation.Nullable;
import java.util.Arrays;

/**
 * The TLS server name of a {@link TcpFlow}: collects the connection's first bytes until
 * {@link Sni} can tell the name, or that there is none; then lets them go.
 *
 * <p>Confined to the event loop.
 */
final class ServerNameReader {

    // The stack's MSS: the first buffer holds two segments, enough for most ClientHellos.
    private final int mss_;

    // The connection's first bytes, until the TLS server name in them is known (or isn't there).
    private byte[] hello_;
    private int helloLength_;
    private boolean helloDone_;
    private String serverName_;

    /* package */ ServerNameReader(
            final int mss) {
        mss_ = mss;
    }

    /**
     * Whether the name is known, or known not to be there: no more bytes are wanted.
     */
    /* package */ boolean isDone() {
        return helloDone_;
    }

    /**
     * The server name, or null if it isn't known (yet).
     */
    @Nullable
    /* package */ String getServerName() {
        return serverName_;
    }

    /**
     * Takes the connection's next {@code length} bytes from {@code payload} at {@code offset}.
     */
    /* package */ void read(
            final byte[] payload,
            final int offset,
            final int length) {
        if (hello_ == null) {
            hello_ = new byte[Math.min(Sni.MAX_CLIENT_HELLO, Math.max(length, 2 * mss_))];
        }

        final int copied = Math.min(length, Sni.MAX_CLIENT_HELLO - helloLength_);
        if (helloLength_ + copied > hello_.length) {
            hello_ = Arrays.copyOf(hello_, Math.min(Sni.MAX_CLIENT_HELLO,
                    Math.max(hello_.length * 2, helloLength_ + copied)));
        }

        System.arraycopy(payload, offset, hello_, helloLength_, copied);
        helloLength_ += copied;
        final Sni.Result result = Sni.parse(hello_, helloLength_);
        if (result.status() == Sni.Status.MORE && helloLength_ < Sni.MAX_CLIENT_HELLO) {
            return;
        }

        serverName_ = result.name();
        helloDone_ = true;
        hello_ = null;
    }

}
