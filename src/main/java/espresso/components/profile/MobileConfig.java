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

import javax.annotation.Nullable;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.UUID;

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * Generates an Apple configuration profile ({@code .mobileconfig}) that sets up the built-in
 * IKEv2 VPN client on iOS and macOS for one Espresso client.
 *
 * <p>The profile pins one cipher suite (the configured encryption, PRF SHA2-256, DH group 19, for
 * both the IKE and Child SAs, with PFS), so iOS offers exactly that. It authenticates with the
 * client's pre-shared key and sends all IPv4 traffic through the tunnel.
 *
 * <p>With {@code onDemand}, Connect On Demand is on with a single rule, connect always, so the
 * device brings the tunnel back by itself after it drops. Which destinations go through the
 * tunnel is not in the profile: iOS routes whatever the server's traffic selectors cover.
 *
 * <p>With {@code killSwitch}, IncludeAllNetworks (iOS 14+, macOS 10.15+) sends all traffic into the
 * tunnel, so none goes out directly while the VPN is down or connecting: no internet until it is up
 * again or turned off. {@code killSwitchAllowLan} lets the local network's own traffic (printers,
 * AirPlay) bypass it (ExcludeLocalNetworks), which is also how TunnelCrack's LocalNet attack leaks.
 *
 * <p>With {@code cellularFallback}, EnableFallback (iOS 13+, not macOS) has the device open a second
 * tunnel over cellular for traffic Wi-Fi Assist moves there when Wi-Fi is poor: a second IKE SA, with
 * a virtual IP of its own. Left out when off, as macOS doesn't know it.
 *
 * <p>The profile contains the key in clear text: treat the file like a password.
 *
 * <p>{@code displayName}: the VPN's name in Settings. {@code remoteAddress}: the DNS name or
 * address the device connects to. {@code serverId}: the server's IKE identity (RemoteIdentifier).
 * {@code clientId}: the device's IKE identity (LocalIdentifier). {@code psk}: the device's
 * pre-shared key. {@code encryption}: the EncryptionAlgorithm for the IKE and Child SAs,
 * "ChaCha20Poly1305" or "AES-256-GCM". {@code onDemand}: whether to turn on Connect On Demand,
 * connecting always. {@code deadPeerDetectionRate}: the DeadPeerDetectionRate: "None", "Low",
 * "Medium" or "High". {@code killSwitch}: whether all traffic must go through the tunnel, or
 * nowhere. {@code killSwitchAllowLan}: with the kill switch, whether local network traffic may
 * bypass it. {@code cellularFallback}: whether to keep a second tunnel over cellular. {@code ppk}:
 * the device's post-quantum preshared key (RFC 8784, iOS 18+), or null for none; its identifier is
 * the client id. {@code ppkMandatory}: with a PPK, whether the device must use it (PPKMandatory).
 */
public record MobileConfig(
        String displayName,
        String remoteAddress,
        String serverId,
        String clientId,
        String psk,
        String encryption,
        boolean onDemand,
        String deadPeerDetectionRate,
        boolean killSwitch,
        boolean killSwitchAllowLan,
        boolean cellularFallback,
        @Nullable byte[] ppk,
        boolean ppkMandatory) {

    /**
     * Child SAs are rekeyed this often; iOS allows up to 1440 (a day).
     */
    private static final int CHILD_LIFETIME_MINUTES = 480;
    private static final int IKE_LIFETIME_MINUTES = 1440;
    private static final int DH_GROUP = 19;

    /**
     * iOS prompts for a username and password while installing a VPN profile that lacks
     * {@code AuthName}/{@code AuthPassword}, even with extended (EAP) authentication off. Espresso
     * never asks for them, so the profile carries the client id and this placeholder rather than
     * a second copy of the key.
     */
    private static final String UNUSED_PASSWORD = "unused";

    public MobileConfig {
        checkNotNull(displayName, "Display name cannot be null.");
        checkNotNull(remoteAddress, "Remote address cannot be null.");
        checkNotNull(serverId, "Server ID cannot be null.");
        checkNotNull(clientId, "Client ID cannot be null.");
        checkNotNull(psk, "PSK cannot be null.");
        checkNotNull(encryption, "Encryption cannot be null.");
        checkNotNull(deadPeerDetectionRate, "Dead peer detection rate cannot be null.");
    }

    public String toXml() {
        // Stable UUIDs, so installing a regenerated profile replaces the old one.
        final String profileUuid = uuid("profile");
        final String vpnUuid = uuid("vpn");
        final String suite = """
                    <dict>
                      <key>EncryptionAlgorithm</key><string>%s</string>
                      <key>IntegrityAlgorithm</key><string>SHA2-256</string>
                      <key>DiffieHellmanGroup</key><integer>%d</integer>
                      <key>LifeTimeInMinutes</key><integer>%d</integer>
                    </dict>""";
        final String onDemandKeys = onDemand
                ? """
                  <key>OnDemandEnabled</key><integer>1</integer>
                  <key>OnDemandRules</key>
                  <array>
                    <dict>
                      <key>Action</key><string>Connect</string>
                    </dict>
                  </array>"""
                : """
                  <key>OnDemandEnabled</key><integer>0</integer>""";
        final int excludeLocalNetworks = killSwitchAllowLan ? 1 : 0;
        final String killSwitchKeys = killSwitch
                ? """
                  <key>IncludeAllNetworks</key><integer>1</integer>
                  <key>ExcludeLocalNetworks</key><integer>%d</integer>""".formatted(excludeLocalNetworks)
                : """
                  <key>IncludeAllNetworks</key><integer>0</integer>""";
        final String fallbackKeys = cellularFallback ? "\n<key>EnableFallback</key><integer>1</integer>" : "";
        final String extraKeys = (onDemandKeys + "\n" + killSwitchKeys + fallbackKeys + ppkKeys()).stripLeading();
        final String ikeSuite = suite.formatted(xml(encryption), DH_GROUP, IKE_LIFETIME_MINUTES);
        final String childSuite = suite.formatted(xml(encryption), DH_GROUP, CHILD_LIFETIME_MINUTES);
        final String extraKeysIndented = extraKeys.indent(8).stripTrailing();
        final String ikeSuiteIndented = ikeSuite.indent(8).stripTrailing();
        final String childSuiteIndented = childSuite.indent(8).stripTrailing();

        return """
                <?xml version="1.0" encoding="UTF-8"?>
                <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
                <plist version="1.0">
                <dict>
                  <key>PayloadContent</key>
                  <array>
                    <dict>
                      <key>IKEv2</key>
                      <dict>
                        <key>RemoteAddress</key><string>%s</string>
                        <key>RemoteIdentifier</key><string>%s</string>
                        <key>LocalIdentifier</key><string>%s</string>
                        <key>AuthenticationMethod</key><string>SharedSecret</string>
                        <key>SharedSecret</key><string>%s</string>
                        <key>ExtendedAuthEnabled</key><integer>0</integer>
                        <key>AuthName</key><string>%s</string>
                        <key>AuthPassword</key><string>%s</string>
                        <key>DeadPeerDetectionRate</key><string>%s</string>
                        <key>DisableMOBIKE</key><integer>0</integer>
                        <key>DisableRedirect</key><integer>1</integer>
                        <key>EnablePFS</key><integer>1</integer>
                        <key>EnableCertificateRevocationCheck</key><integer>0</integer>
                        <key>UseConfigurationAttributeInternalIPSubnet</key><integer>0</integer>
                %s
                        <key>IKESecurityAssociationParameters</key>
                %s
                        <key>ChildSecurityAssociationParameters</key>
                %s
                      </dict>
                      <key>IPv4</key>
                      <dict>
                        <key>OverridePrimary</key><integer>1</integer>
                      </dict>
                      <key>PayloadDescription</key><string>Configures the %s IKEv2 VPN</string>
                      <key>PayloadDisplayName</key><string>%s</string>
                      <key>PayloadIdentifier</key><string>com.apple.vpn.managed.%s</string>
                      <key>PayloadType</key><string>com.apple.vpn.managed</string>
                      <key>PayloadUUID</key><string>%s</string>
                      <key>PayloadVersion</key><integer>1</integer>
                      <key>UserDefinedName</key><string>%s</string>
                      <key>VPNType</key><string>IKEv2</string>
                    </dict>
                  </array>
                  <key>PayloadDisplayName</key><string>%s</string>
                  <key>PayloadIdentifier</key><string>espresso.vpn.%s</string>
                  <key>PayloadRemovalDisallowed</key><false/>
                  <key>PayloadType</key><string>Configuration</string>
                  <key>PayloadUUID</key><string>%s</string>
                  <key>PayloadVersion</key><integer>1</integer>
                </dict>
                </plist>
                """.formatted(
                xml(remoteAddress), xml(serverId), xml(clientId), xml(psk), xml(clientId), UNUSED_PASSWORD,
                xml(deadPeerDetectionRate),
                extraKeysIndented,
                ikeSuiteIndented,
                childSuiteIndented,
                xml(displayName), xml(displayName), vpnUuid, vpnUuid, xml(displayName),
                xml(displayName), profileUuid, profileUuid);
    }

    /**
     * The PPK, PPKIdentifier and PPKMandatory keys, or nothing for a device without a PPK.
     */
    private String ppkKeys() {
        if (ppk == null) {
            return "";
        }

        return """

                <key>PPK</key><data>%s</data>
                <key>PPKIdentifier</key><string>%s</string>
                <key>PPKMandatory</key><integer>%d</integer>""".formatted(Base64.getEncoder().encodeToString(ppk),
                xml(clientId), ppkMandatory ? 1 : 0);
    }

    private String uuid(
            final String kind) {
        return UUID.nameUUIDFromBytes(("espresso:" + kind + ":" + serverId + ":" + clientId)
                .getBytes(StandardCharsets.UTF_8)).toString().toUpperCase();
    }

    private static String xml(
            final String value) {
        return value.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&apos;");
    }

}
