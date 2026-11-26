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

package espresso.components.clients;

import java.util.List;
import java.util.Optional;

/**
 * The devices allowed to connect, read from {@code espresso.clients}. Each has an identity
 * (the IKE IDi, the profile's LocalIdentifier) and its own pre-shared key, so one device can
 * be revoked by deleting its entry.
 */
public interface ClientsConfig {

    String CLIENTS_CONFIG_PATH = "clients";

    String ID_PROP = "id";
    String PSK_PROP = "psk";

    /**
     * One allowed device.
     *
     * @param id the device's IKE identity
     * @param psk its pre-shared key, as configured (the UTF-8 bytes are the key)
     */
    record Client(
            String id,
            String psk) {

        @Override
        public String toString() {
            // Never log the key.
            return "Client[" + id + "]";
        }

    }

    List<Client> getClients();

    Optional<Client> find(
            String id);

}
