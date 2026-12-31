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

import java.time.Duration;
import java.util.Optional;

/**
 * Settings for generated {@code .mobileconfig} profiles, read from {@code espresso.profile}.
 */
public interface ProfileConfig {

    String PROFILE_CONFIG_PATH = "profile";

    String REMOTE_ADDRESS_PROP = "remote-address";
    String DISPLAY_NAME_PROP = "display-name";
    String ENCRYPTION_PROP = "encryption";
    String ON_DEMAND_PROP = "on-demand";
    String DEAD_PEER_DETECTION_PROP = "dead-peer-detection";
    String KILL_SWITCH_PROP = "kill-switch";
    String KILL_SWITCH_ALLOW_LAN_PROP = "kill-switch-allow-lan";
    String CELLULAR_FALLBACK_PROP = "cellular-fallback";

    String AES_256_GCM = "AES-256-GCM";
    String CHACHA20_POLY1305 = "ChaCha20Poly1305";

    /**
     * The DNS name (or address) devices connect to.
     */
    String getRemoteAddress();

    /**
     * The VPN's name in iOS/macOS Settings.
     */
    String getDisplayName();

    /**
     * The profile's EncryptionAlgorithm, for both the IKE and Child SAs: {@link #AES_256_GCM}, or
     * {@link #CHACHA20_POLY1305}, which is much faster on a server without AES instructions.
     */
    String getEncryption();

    /**
     * Whether profiles turn on Connect On Demand with a single rule, connect always: the device
     * brings the tunnel up whenever it has a network, and again after it drops, e.g. when the
     * server restarts.
     */
    boolean isOnDemand();

    /**
     * The profile's DeadPeerDetectionRate: how often an idle device checks that the tunnel is
     * still up, and so how soon it notices the server restarted. One of {@link DeadPeerDetection}.
     */
    DeadPeerDetection getDeadPeerDetection();

    /**
     * Whether profiles send all traffic into the tunnel (IncludeAllNetworks), so none goes out
     * directly while the VPN is down: no internet then, rather than internet without the VPN.
     */
    boolean isKillSwitch();

    /**
     * With the kill switch on, whether the local network's own traffic (printers, AirPlay) may
     * bypass the tunnel (ExcludeLocalNetworks).
     */
    boolean isKillSwitchAllowLan();

    /**
     * Whether iPhones keep a second tunnel over cellular for traffic Wi-Fi Assist moves there when
     * Wi-Fi is poor (EnableFallback).
     */
    boolean isCellularFallback();

    /**
     * Apple's DeadPeerDetectionRate values, with how often each checks an idle tunnel.
     */
    enum DeadPeerDetection {

        NONE("None", null),
        LOW("Low", Duration.ofMinutes(30)),
        MEDIUM("Medium", Duration.ofMinutes(10)),
        HIGH("High", Duration.ofMinutes(1));

        private final String profileValue_;
        private final Duration interval_;

        DeadPeerDetection(
                final String profileValue,
                final Duration interval) {
            profileValue_ = profileValue;
            interval_ = interval;
        }

        /**
         * The value as a profile spells it, e.g. "Medium".
         */
        public String getProfileValue() {
            return profileValue_;
        }

        /**
         * How often an idle device checks the tunnel; empty for {@link #NONE}, which never does.
         */
        public Optional<Duration> getInterval() {
            return Optional.ofNullable(interval_);
        }

    }

}
