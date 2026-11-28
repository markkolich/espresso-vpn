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

package espresso.components.network;

import com.google.common.collect.ImmutableList;
import espresso.exceptions.EspressoException;
import espresso.engine.net.Cidr;
import org.junit.jupiter.api.Test;

import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class EspressoNetworkConfigTest {

    @Test
    public void parsesRoutes() {
        assertEquals(ImmutableList.of(Cidr.parse("192.168.1.0/24"), Cidr.parse("0.0.0.0/0")),
                EspressoNetworkConfig.parseRoutes(ImmutableList.of("192.168.1.0/24", " 0.0.0.0/0 ")));
    }

    @Test
    public void rejectsBadRoutes() {
        assertThrows(EspressoException.class, () -> EspressoNetworkConfig.parseRoutes(ImmutableList.of()));
        assertThrows(EspressoException.class,
                () -> EspressoNetworkConfig.parseRoutes(ImmutableList.of("192.168.1.0")));
        assertThrows(EspressoException.class,
                () -> EspressoNetworkConfig.parseRoutes(ImmutableList.of("192.168.1.0/33")));
        assertThrows(EspressoException.class,
                () -> EspressoNetworkConfig.parseRoutes(Collections.nCopies(33, "10.0.0.0/8")));
    }

    @Test
    public void parsesTheTransport() {
        assertTrue(EspressoNetworkConfig.parseTransport("auto"));
        assertTrue(EspressoNetworkConfig.parseTransport(" AUTO "));
        assertFalse(EspressoNetworkConfig.parseTransport("nio"));
        assertThrows(EspressoException.class, () -> EspressoNetworkConfig.parseTransport("epoll"));
    }

}
