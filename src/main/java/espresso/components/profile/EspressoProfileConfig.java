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
import com.typesafe.config.Config;
import curacao.annotations.Component;
import curacao.annotations.Injectable;
import espresso.components.clients.ClientsConfig;
import espresso.components.config.EspressoConfig;
import espresso.components.ike.IkeConfig;
import espresso.components.network.NetworkConfig;
import espresso.engine.net.Cidr;
import espresso.exceptions.EspressoException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

@Component
public final class EspressoProfileConfig implements ProfileConfig {

    private static final Logger LOG = LoggerFactory.getLogger(EspressoProfileConfig.class);

    private final String remoteAddress_;
    private final String displayName_;
    private final String encryption_;
    private final boolean onDemand_;
    private final DeadPeerDetection deadPeerDetection_;
    private final boolean killSwitch_;
    private final boolean killSwitchAllowLan_;
    private final boolean cellularFallback_;

    @Injectable
    public EspressoProfileConfig(
            final EspressoConfig espressoConfig,
            final IkeConfig ikeConfig,
            final NetworkConfig networkConfig,
            final ClientsConfig clientsConfig) {
        final Config config = espressoConfig.getEspressoConfig().getConfig(PROFILE_CONFIG_PATH);
        remoteAddress_ = config.getString(REMOTE_ADDRESS_PROP);
        displayName_ = config.getString(DISPLAY_NAME_PROP);
        encryption_ = toProfileEncryption(config.getString(ENCRYPTION_PROP));
        onDemand_ = config.getBoolean(ON_DEMAND_PROP);
        deadPeerDetection_ = toDeadPeerDetection(config.getString(DEAD_PEER_DETECTION_PROP));
        killSwitch_ = config.getBoolean(KILL_SWITCH_PROP);
        killSwitchAllowLan_ = config.getBoolean(KILL_SWITCH_ALLOW_LAN_PROP);
        cellularFallback_ = config.getBoolean(CELLULAR_FALLBACK_PROP);
        checkKillSwitch(killSwitchDevices(killSwitch_, clientsConfig.getClients()), networkConfig.getRoutes());
        // Espresso removes a client it hasn't heard from in idle-timeout. A device that checks less
        // often than that loses its tunnel while idle without noticing, until it next checks.
        final Duration idleTimeout = ikeConfig.getIdleTimeout();
        final Optional<Duration> interval = deadPeerDetection_.getInterval();
        if (interval.isEmpty() || interval.get().compareTo(idleTimeout) >= 0) {
            LOG.warn("'espresso.profile.dead-peer-detection' is {}, but 'espresso.ike.idle-timeout' is {}: "
                    + "idle devices will keep a dead tunnel; use a faster rate or a longer timeout",
                    deadPeerDetection_.getProfileValue(), idleTimeout);
        }
    }

    /**
     * The devices whose profiles have the kill switch: each one's own setting, else the default.
     */
    /* package */ static List<String> killSwitchDevices(
            final boolean defaultKillSwitch,
            final List<ClientsConfig.Client> clients) {
        return clients.stream()
                .filter(c -> c.isKillSwitch(defaultKillSwitch))
                .map(ClientsConfig.Client::id)
                .collect(ImmutableList.toImmutableList());
    }

    /**
     * The kill switch sends all of a device's traffic into the tunnel, and a split tunnel drops
     * whatever is outside its routes: together, no internet at all. Refused at startup if any
     * device has it.
     */
    /* package */ static void checkKillSwitch(
            final List<String> killSwitchDevices,
            final List<Cidr> routes) {
        if (!killSwitchDevices.isEmpty() && routes.stream().noneMatch(route -> route.prefixLength() == 0)) {
            throw new EspressoException("The kill switch (" + String.join(", ", killSwitchDevices) + ") sends all "
                    + "traffic into the tunnel, but 'espresso.network.routes' " + routes + " is a split tunnel that "
                    + "drops the rest: those devices would have no internet. Use routes = [\"0.0.0.0/0\"] or turn "
                    + "the kill switch off");
        }
    }

    /**
     * The DeadPeerDetectionRate for a configured name, in any case.
     */
    /* package */ static DeadPeerDetection toDeadPeerDetection(
            final String configured) {
        return Arrays.stream(DeadPeerDetection.values())
                .filter(rate -> rate.getProfileValue().equalsIgnoreCase(configured.trim()))
                .findFirst()
                .orElseThrow(() -> new EspressoException("'espresso.profile.dead-peer-detection' must be "
                        + "\"None\", \"Low\", \"Medium\" or \"High\": " + configured));
    }

    /**
     * The profile's EncryptionAlgorithm value for a configured name. Case and the hyphen in
     * "ChaCha20-Poly1305" (how it is usually written) don't matter; Apple's spelling has none.
     */
    /* package */ static String toProfileEncryption(
            final String configured) {
        final String normalized = configured.trim().toUpperCase(Locale.ROOT);
        if (normalized.equals(AES_256_GCM.toUpperCase(Locale.ROOT))) {
            return AES_256_GCM;
        }

        if (normalized.replace("-", "").equals(CHACHA20_POLY1305.toUpperCase(Locale.ROOT))) {
            return CHACHA20_POLY1305;
        }

        throw new EspressoException("'espresso.profile.encryption' must be \"" + AES_256_GCM
                + "\" or \"ChaCha20-Poly1305\": " + configured);
    }

    @Override
    public String getRemoteAddress() {
        return remoteAddress_;
    }

    @Override
    public String getDisplayName() {
        return displayName_;
    }

    @Override
    public String getEncryption() {
        return encryption_;
    }

    @Override
    public boolean isOnDemand() {
        return onDemand_;
    }

    @Override
    public DeadPeerDetection getDeadPeerDetection() {
        return deadPeerDetection_;
    }

    @Override
    public boolean isKillSwitch() {
        return killSwitch_;
    }

    @Override
    public boolean isKillSwitchAllowLan() {
        return killSwitchAllowLan_;
    }

    @Override
    public boolean isCellularFallback() {
        return cellularFallback_;
    }

}
