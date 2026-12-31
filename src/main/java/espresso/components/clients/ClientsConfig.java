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

import javax.annotation.Nullable;
import java.util.Base64;
import java.util.List;
import java.util.Optional;

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * The devices allowed to connect, read from {@code espresso.clients}. Each has an identity
 * (the IKE IDi, the profile's LocalIdentifier) and its own pre-shared key, so one device can
 * be revoked by deleting its entry.
 */
public interface ClientsConfig {

    String CLIENTS_CONFIG_PATH = "clients";

    String ID_PROP = "id";
    String PSK_PROP = "psk";
    String PPK_PROP = "ppk";
    String PPK_REQUIRED_PROP = "ppk-required";
    String ON_DEMAND_PROP = "on-demand";
    String KILL_SWITCH_PROP = "kill-switch";
    String CELLULAR_FALLBACK_PROP = "cellular-fallback";

    /**
     * One allowed device.
     *
     * <p>{@code id}: the device's IKE identity. {@code psk}: its pre-shared key, as configured (the
     * UTF-8 bytes are the key). {@code ppk}: its post-quantum preshared key (RFC 8784), base64 as
     * configured, or null for none; the decoded bytes are the key. {@code ppkRequired}: whether,
     * having a PPK, the device must use it to connect. {@code onDemand}: whether this device's
     * profile turns on Connect On Demand, overriding {@code espresso.profile.on-demand}; null to
     * follow it. {@code killSwitch}: whether this device's profile has the kill switch, overriding
     * {@code espresso.profile.kill-switch}; null to follow it. {@code cellularFallback}: whether
     * this device's profile has a second tunnel over cellular, overriding
     * {@code espresso.profile.cellular-fallback}; null to follow it.
     */
    record Client(
            String id,
            String psk,
            @Nullable String ppk,
            boolean ppkRequired,
            @Nullable Boolean onDemand,
            @Nullable Boolean killSwitch,
            @Nullable Boolean cellularFallback) {

        public Client {
            checkNotNull(id, "ID cannot be null.");
            checkNotNull(psk, "PSK cannot be null.");
        }

        /**
         * A device with only a pre-shared key.
         */
        public Client(
                final String clientId,
                final String clientPsk) {
            this(clientId, clientPsk, null, false, null, null, null);
        }

        /**
         * A device with a pre-shared key and a post-quantum preshared key.
         */
        public Client(
                final String clientId,
                final String clientPsk,
                final String clientPpk,
                final boolean clientPpkRequired) {
            this(clientId, clientPsk, clientPpk, clientPpkRequired, null, null, null);
        }

        /**
         * Whether this device's profile has the kill switch: its own setting if it has one, else
         * {@code defaultKillSwitch} ({@code espresso.profile.kill-switch}).
         */
        public boolean isKillSwitch(
                final boolean defaultKillSwitch) {
            return killSwitch != null ? killSwitch : defaultKillSwitch;
        }

        /**
         * Whether this device's profile has a second tunnel over cellular: its own setting if it
         * has one, else {@code defaultCellularFallback} ({@code espresso.profile.cellular-fallback}).
         */
        public boolean isCellularFallback(
                final boolean defaultCellularFallback) {
            return cellularFallback != null ? cellularFallback : defaultCellularFallback;
        }

        /**
         * Whether this device's profile turns on Connect On Demand: its own setting if it has one,
         * else {@code defaultOnDemand} ({@code espresso.profile.on-demand}).
         */
        public boolean isOnDemand(
                final boolean defaultOnDemand) {
            return onDemand != null ? onDemand : defaultOnDemand;
        }

        /**
         * The decoded post-quantum preshared key, if the device has one.
         */
        public Optional<byte[]> ppkBytes() {
            return Optional.ofNullable(ppk).map(value -> Base64.getDecoder().decode(value.trim()));
        }

        @Override
        public String toString() {
            // Never log the key.
            return "Client[" + id + "]";
        }

    }

    List<Client> getClients();

    Optional<Client> find(
            final String id);

}
