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

package espresso.components.config;

import com.google.common.collect.ImmutableList;
import com.typesafe.config.ConfigFactory;
import com.typesafe.config.ConfigOrigin;
import com.typesafe.config.ConfigOriginFactory;
import espresso.components.clients.ClientsConfig;
import espresso.components.profile.ProfileConfig;
import espresso.engine.net.Cidr;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

public final class ConfigSummaryTest {

    @Test
    public void namesWhereAValueCameFromTest() {
        final ConfigOrigin fromDefaults = ConfigFactory.parseResources("application.conf")
                .getValue("espresso.dev-mode")
                .origin();
        final ConfigOrigin fromFile = ConfigFactory.parseResources("espresso-test.conf")
                .getValue("espresso.dev-mode")
                .origin();

        assertEquals("default", ConfigSummary.source(fromDefaults));
        assertEquals("espresso-test.conf", ConfigSummary.source(fromFile));
        assertEquals("espresso.conf", ConfigSummary.source(ConfigOriginFactory.newFile("/opt/foobar/espresso.conf")));
        assertEquals("system properties", ConfigSummary.source(ConfigOriginFactory.newSimple("system properties")));
    }

    @Test
    public void describesRoutesTest() {
        assertEquals("full tunnel (0.0.0.0/0)", ConfigSummary.routes(ImmutableList.of(Cidr.parse("0.0.0.0/0"))));
        assertEquals("split tunnel: 192.168.1.0/24, 10.0.0.0/8, plus the pool", ConfigSummary.routes(
                ImmutableList.of(Cidr.parse("192.168.1.0/24"), Cidr.parse("10.0.0.0/8"))));
    }

    @Test
    public void describesDeadPeerDetectionTest() {
        assertEquals("High (every minute)", ConfigSummary.deadPeerDetection(ProfileConfig.DeadPeerDetection.HIGH));
        assertEquals("Low (every 30 minutes)", ConfigSummary.deadPeerDetection(ProfileConfig.DeadPeerDetection.LOW));
        assertEquals("None (never checks)", ConfigSummary.deadPeerDetection(ProfileConfig.DeadPeerDetection.NONE));
    }

    @Test
    public void describesThreadsTest() {
        assertEquals("1 (everything on one thread)", ConfigSummary.threads(1));
        assertEquals("2 (1 main, 1 encrypting)", ConfigSummary.threads(2));
    }

    @Test
    public void describesPpksTest() {
        final ClientsConfig.Client none = new ClientsConfig.Client("foo", "foo-test-key-0123456789abcdef");
        final ClientsConfig.Client required = new ClientsConfig.Client("bar", "bar-test-key-0123456789abcdef",
                "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", true);
        assertEquals("off", ConfigSummary.ppks(ImmutableList.of(none)));
        assertEquals("1 of 2 devices (1 required)", ConfigSummary.ppks(ImmutableList.of(none, required)));
    }

    @Test
    public void describesOnDemandPerDeviceTest() {
        final ClientsConfig.Client foo = new ClientsConfig.Client("foo", "foo-test-key-0123456789abcdef");
        final ClientsConfig.Client bar = new ClientsConfig.Client("bar", "bar-test-key-0123456789abcdef", null,
                false, true, null, null);
        final ClientsConfig.Client baz = new ClientsConfig.Client("baz", "baz-test-key-0123456789abcdef", null,
                false, false, null, null);
        assertEquals("off", ConfigSummary.onDemand(false, ImmutableList.of(foo)));
        assertEquals("off; on for bar", ConfigSummary.onDemand(false, ImmutableList.of(foo, bar, baz)));
        assertEquals("on; off for baz", ConfigSummary.onDemand(true, ImmutableList.of(foo, bar, baz)));
    }

    @Test
    public void describesTheKillSwitchPerDeviceTest() {
        final ClientsConfig.Client foo = new ClientsConfig.Client("foo", "foo-test-key-0123456789abcdef");
        final ClientsConfig.Client bar = new ClientsConfig.Client("bar", "bar-test-key-0123456789abcdef", null,
                false, null, true, null);
        assertEquals("off; on for bar",
                ConfigSummary.perDevice(false, ImmutableList.of(foo, bar), ClientsConfig.Client::killSwitch));
        // A device that sets the same as the default isn't an exception.
        assertEquals("on", ConfigSummary.perDevice(true, ImmutableList.of(foo, bar), ClientsConfig.Client::killSwitch));
    }

    @Test
    public void describesCellularFallbackPerDeviceTest() {
        final ClientsConfig.Client foo = new ClientsConfig.Client("foo", "foo-test-key-0123456789abcdef");
        final ClientsConfig.Client bar = new ClientsConfig.Client("bar", "bar-test-key-0123456789abcdef", null,
                false, null, null, true);
        assertEquals("off; on for bar", ConfigSummary.perDevice(false, ImmutableList.of(foo, bar),
                ClientsConfig.Client::cellularFallback));
    }

}
