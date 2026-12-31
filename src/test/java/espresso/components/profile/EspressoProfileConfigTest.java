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

package espresso.components.profile;

import com.google.common.collect.ImmutableList;
import espresso.components.clients.ClientsConfig;
import espresso.engine.net.Cidr;
import espresso.exceptions.EspressoException;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

public final class EspressoProfileConfigTest {

    @Test
    public void acceptsEitherSpellingOfEachCipherTest() {
        assertEquals(ProfileConfig.AES_256_GCM, EspressoProfileConfig.toProfileEncryption("AES-256-GCM"));
        assertEquals(ProfileConfig.AES_256_GCM, EspressoProfileConfig.toProfileEncryption("aes-256-gcm"));
        // Profiles need Apple's spelling, without the hyphen.
        assertEquals("ChaCha20Poly1305", EspressoProfileConfig.toProfileEncryption("ChaCha20-Poly1305"));
        assertEquals("ChaCha20Poly1305", EspressoProfileConfig.toProfileEncryption("ChaCha20Poly1305"));
        assertEquals("ChaCha20Poly1305", EspressoProfileConfig.toProfileEncryption(" chacha20-poly1305 "));
    }

    @Test
    public void rejectsAnythingElseTest() {
        assertThrows(EspressoException.class, () -> EspressoProfileConfig.toProfileEncryption("AES-128-GCM"));
        assertThrows(EspressoException.class, () -> EspressoProfileConfig.toProfileEncryption("3DES"));
    }

    @Test
    public void acceptsEachDeadPeerDetectionRateInAnyCaseTest() {
        assertEquals(ProfileConfig.DeadPeerDetection.NONE, EspressoProfileConfig.toDeadPeerDetection("None"));
        assertEquals(ProfileConfig.DeadPeerDetection.LOW, EspressoProfileConfig.toDeadPeerDetection("low"));
        assertEquals(ProfileConfig.DeadPeerDetection.MEDIUM, EspressoProfileConfig.toDeadPeerDetection("Medium"));
        assertEquals(ProfileConfig.DeadPeerDetection.HIGH, EspressoProfileConfig.toDeadPeerDetection(" HIGH "));
        assertEquals("High", ProfileConfig.DeadPeerDetection.HIGH.getProfileValue());
    }

    @Test
    public void rejectsOtherDeadPeerDetectionRatesTest() {
        assertThrows(EspressoException.class, () -> EspressoProfileConfig.toDeadPeerDetection("Fast"));
        assertThrows(EspressoException.class, () -> EspressoProfileConfig.toDeadPeerDetection("1m"));
    }

    @Test
    public void killSwitchNeedsAFullTunnelTest() {
        final List<Cidr> full = ImmutableList.of(Cidr.parse("0.0.0.0/0"));
        final List<Cidr> split = ImmutableList.of(Cidr.parse("192.168.1.0/24"), Cidr.parse("10.77.0.0/24"));
        EspressoProfileConfig.checkKillSwitch(ImmutableList.of("foobar"), full);
        EspressoProfileConfig.checkKillSwitch(ImmutableList.of(), split);
        assertThrows(EspressoException.class,
                () -> EspressoProfileConfig.checkKillSwitch(ImmutableList.of("foobar"), split));
    }

    @Test
    public void killSwitchDevicesAreEachDevicesOwnOrTheDefaultTest() {
        final ClientsConfig.Client foo = new ClientsConfig.Client("foo", "foo-test-key-0123456789abcdef");
        final ClientsConfig.Client bar = new ClientsConfig.Client("bar", "bar-test-key-0123456789abcdef", null,
                false, null, true, null);
        final ClientsConfig.Client baz = new ClientsConfig.Client("baz", "baz-test-key-0123456789abcdef", null,
                false, null, false, null);
        assertEquals(ImmutableList.of("bar"),
                EspressoProfileConfig.killSwitchDevices(false, ImmutableList.of(foo, bar, baz)));
        assertEquals(ImmutableList.of("foo", "bar"),
                EspressoProfileConfig.killSwitchDevices(true, ImmutableList.of(foo, bar, baz)));
    }

}
