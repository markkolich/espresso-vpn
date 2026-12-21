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
import java.util.List;

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * One IKE SA, formatted for display.
 *
 * <p>{@code identity}: the client identity, or "-" before authentication. {@code virtualIp}:
 * the client's tunnel address. {@code peer}: where the client is now. {@code state}: the SA
 * state. {@code suite}: the IKE algorithms. {@code mobike}: "yes" or "no". {@code postQuantum}:
 * "yes" if a post-quantum preshared key is mixed into its keys, else "no". {@code age}: how
 * long ago the SA was created. {@code idle}: how long since the client was heard from.
 * {@code tunnels}: the Child SAs.
 */
public record Sa(
        @Nullable String identity,
        @Nullable String virtualIp,
        String peer,
        @Nullable String state,
        String suite,
        String mobike,
        String postQuantum,
        String age,
        String idle,
        List<Tunnel> tunnels) {

    public Sa {
        checkNotNull(peer, "Peer cannot be null.");
        checkNotNull(suite, "Suite cannot be null.");
        checkNotNull(mobike, "Mobike cannot be null.");
        checkNotNull(postQuantum, "Post quantum cannot be null.");
        checkNotNull(age, "Age cannot be null.");
        checkNotNull(idle, "Idle cannot be null.");
        checkNotNull(tunnels, "Tunnels cannot be null.");
    }

}
