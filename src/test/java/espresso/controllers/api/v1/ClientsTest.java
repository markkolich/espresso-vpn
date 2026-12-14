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

package espresso.controllers.api.v1;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class ClientsTest {

    /**
     * Disabling or enabling a device is obeyed only for a page opened at an address, so a site that
     * points its own name at the gateway (DNS rebinding) can't.
     */
    @Test
    public void onlyRequestsAddressedByIpOrLocalhostMayDisableDevicesTest() {
        assertTrue(Clients.isAddressedByIp("10.77.0.1:8083"));
        assertTrue(Clients.isAddressedByIp("10.77.0.1"));
        assertTrue(Clients.isAddressedByIp("127.0.0.1:8080"));
        assertTrue(Clients.isAddressedByIp("localhost:8080"));
        assertTrue(Clients.isAddressedByIp("LOCALHOST"));
        assertTrue(Clients.isAddressedByIp("[::1]:8080"));

        assertFalse(Clients.isAddressedByIp(null));
        assertFalse(Clients.isAddressedByIp(""));
        assertFalse(Clients.isAddressedByIp("evil.example.com"));
        assertFalse(Clients.isAddressedByIp("evil.example.com:8083"));
        assertFalse(Clients.isAddressedByIp("10.77.0.1.evil.example.com"));
        assertFalse(Clients.isAddressedByIp("localhost.evil.example.com"));
        assertFalse(Clients.isAddressedByIp("10.77.0.1:8083:80"));
    }

}
