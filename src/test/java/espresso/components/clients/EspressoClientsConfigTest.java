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

package espresso.components.clients;

import espresso.exceptions.EspressoException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class EspressoClientsConfigTest {

    private static final String PSK = "foobar-test-key-0123456789abcdef";

    @Test
    public void acceptsA256BitPpkTest() {
        EspressoClientsConfig.checkPpk(new ClientsConfig.Client("foobar", PSK,
                "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", true));
        EspressoClientsConfig.checkPpk(new ClientsConfig.Client("foobar", PSK));
    }

    @Test
    public void refusesWeakOrMalformedPpksTest() {
        // 128 bits.
        assertThrows(EspressoException.class, () -> EspressoClientsConfig.checkPpk(
                new ClientsConfig.Client("foobar", PSK, "AAECAwQFBgcICQoLDA0ODw==", true)));
        assertThrows(EspressoException.class, () -> EspressoClientsConfig.checkPpk(
                new ClientsConfig.Client("foobar", PSK, "not base64!", true)));
    }

    @Test
    public void onDemandFollowsTheDefaultUnlessSetTest() {
        assertTrue(new ClientsConfig.Client("foobar", PSK).isOnDemand(true));
        assertFalse(new ClientsConfig.Client("foobar", PSK).isOnDemand(false));
        assertTrue(new ClientsConfig.Client("foobar", PSK, null, false, true, null, null).isOnDemand(false));
        assertFalse(new ClientsConfig.Client("foobar", PSK, null, false, false, null, null).isOnDemand(true));
    }

    @Test
    public void cellularFallbackFollowsTheDefaultUnlessSetTest() {
        assertTrue(new ClientsConfig.Client("foobar", PSK).isCellularFallback(true));
        assertFalse(new ClientsConfig.Client("foobar", PSK).isCellularFallback(false));
        assertTrue(new ClientsConfig.Client("foobar", PSK, null, false, null, null, true).isCellularFallback(false));
        assertFalse(new ClientsConfig.Client("foobar", PSK, null, false, null, null, false).isCellularFallback(true));
    }

    @Test
    public void killSwitchFollowsTheDefaultUnlessSetTest() {
        assertTrue(new ClientsConfig.Client("foobar", PSK).isKillSwitch(true));
        assertFalse(new ClientsConfig.Client("foobar", PSK).isKillSwitch(false));
        assertTrue(new ClientsConfig.Client("foobar", PSK, null, false, null, true, null).isKillSwitch(false));
        assertFalse(new ClientsConfig.Client("foobar", PSK, null, false, null, false, null).isKillSwitch(true));
    }

}
