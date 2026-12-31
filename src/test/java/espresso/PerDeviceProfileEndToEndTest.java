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

package espresso;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A device's own on-demand, kill-switch and cellular-fallback override those of
 * {@code espresso.profile} for its profile alone.
 */
public final class PerDeviceProfileEndToEndTest extends AbstractEndToEndTest {

    private static final String ON = "<key>OnDemandEnabled</key><integer>1</integer>";
    private static final String OFF = "<key>OnDemandEnabled</key><integer>0</integer>";

    public PerDeviceProfileEndToEndTest() {
        super("espresso-per-device-test.conf");
    }

    @Test
    public void eachDeviceGetsItsOwnOrTheDefaultTest() throws Exception {
        final String alice = get("/clients/alice/mobileconfig").body();
        assertTrue(alice.contains(ON), "alice follows the default");
        assertTrue(alice.contains("<key>Action</key><string>Connect</string>"));

        final String bob = get("/clients/bob@example.com/mobileconfig").body();
        assertTrue(bob.contains(OFF), "bob turns it off for himself");
        assertFalse(bob.contains("<key>OnDemandRules</key>"));
    }

    @Test
    public void eachDeviceGetsItsOwnKillSwitchOrTheDefaultTest() throws Exception {
        assertTrue(get("/clients/alice/mobileconfig").body()
                .contains("<key>IncludeAllNetworks</key><integer>1</integer>"), "alice turns it on for herself");
        assertTrue(get("/clients/bob@example.com/mobileconfig").body()
                .contains("<key>IncludeAllNetworks</key><integer>0</integer>"), "bob follows the default");
    }

    @Test
    public void eachDeviceGetsItsOwnCellularFallbackOrTheDefaultTest() throws Exception {
        assertTrue(get("/clients/alice/mobileconfig").body()
                .contains("<key>EnableFallback</key><integer>1</integer>"), "alice turns it on for herself");
        assertFalse(get("/clients/bob@example.com/mobileconfig").body().contains("EnableFallback"),
                "bob follows the default, off");
    }

    @Test
    public void theConfigurationPageSaysWhoDiffersTest() throws Exception {
        final String config = get("/config").body();
        assertTrue(config.contains("on; off for bob@example.com"));
        assertTrue(config.contains("off; on for alice"));
    }

}
