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

package espresso.profile;

import java.nio.charset.StandardCharsets;
import java.util.UUID;

/**
 * Generates an Apple configuration profile ({@code .mobileconfig}) that sets up the built-in
 * IKEv2 VPN client on iOS and macOS for one Espresso client.
 *
 * <p>The profile pins the one cipher suite Espresso prefers (AES-256-GCM, PRF SHA2-256, DH group
 * 19, for both the IKE and Child SAs, with PFS), so iOS offers exactly that. It authenticates
 * with the client's pre-shared key and sends all IPv4 traffic through the tunnel.
 *
 * <p>The profile contains the key in clear text: treat the file like a password.
 *
 * @param displayName the VPN's name in Settings
 * @param remoteAddress the DNS name or address the device connects to
 * @param serverId the server's IKE identity (RemoteIdentifier)
 * @param clientId the device's IKE identity (LocalIdentifier)
 * @param psk the device's pre-shared key
 * @param encryption the EncryptionAlgorithm for the IKE and Child SAs, e.g. "AES-256-GCM"
 */
public record MobileConfig(
        String displayName,
        String remoteAddress,
        String serverId,
        String clientId,
        String psk,
        String encryption) {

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
                        <key>DeadPeerDetectionRate</key><string>Medium</string>
                        <key>DisableMOBIKE</key><integer>0</integer>
                        <key>DisableRedirect</key><integer>1</integer>
                        <key>EnablePFS</key><integer>1</integer>
                        <key>EnableCertificateRevocationCheck</key><integer>0</integer>
                        <key>UseConfigurationAttributeInternalIPSubnet</key><integer>0</integer>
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
                  <key>PayloadDisplayName</key><string>%s (%s)</string>
                  <key>PayloadIdentifier</key><string>espresso.vpn.%s</string>
                  <key>PayloadRemovalDisallowed</key><false/>
                  <key>PayloadType</key><string>Configuration</string>
                  <key>PayloadUUID</key><string>%s</string>
                  <key>PayloadVersion</key><integer>1</integer>
                </dict>
                </plist>
                """.formatted(
                xml(remoteAddress), xml(serverId), xml(clientId), xml(psk), xml(clientId), UNUSED_PASSWORD,
                suite.formatted(xml(encryption), DH_GROUP, IKE_LIFETIME_MINUTES).indent(8).stripTrailing(),
                suite.formatted(xml(encryption), DH_GROUP, CHILD_LIFETIME_MINUTES).indent(8).stripTrailing(),
                xml(displayName), xml(displayName), vpnUuid, vpnUuid, xml(displayName),
                xml(displayName), xml(clientId), profileUuid, profileUuid);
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
