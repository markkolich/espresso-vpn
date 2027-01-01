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
import com.google.common.net.InetAddresses;
import com.typesafe.config.Config;
import com.typesafe.config.ConfigOrigin;
import com.typesafe.config.ConfigValue;
import curacao.annotations.Component;
import curacao.annotations.Injectable;
import espresso.components.clients.ClientsConfig;
import espresso.components.ike.IkeConfig;
import espresso.components.network.NetworkConfig;
import espresso.components.profile.ProfileConfig;
import espresso.engine.net.Cidr;
import espresso.engine.net.Ipv4;
import espresso.engine.net.NetStack;

import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.function.Function;
import java.util.stream.Collectors;

import static com.google.common.base.Preconditions.checkNotNull;

/**
 * The settings worth knowing about a running server, for the status page and
 * {@code api/v1/config}: what profiles hand out, how the tunnel is set up, and the limits. Each
 * says where its value came from: Espresso's defaults, the config file, or system properties.
 * Keys are never included.
 *
 * <p>The configuration is read once at startup, so this is built once too.
 */
@Component
public final class ConfigSummary {

    /**
     * Where the defaults live: {@code src/main/resources/application.conf}.
     */
    private static final String DEFAULTS_RESOURCE = "application.conf";
    private static final String DEFAULT = "default";
    private static final String ON = "on";
    private static final String OFF = "off";
    private static final String PREFIX = "espresso.";

    private final Config config_;
    private final List<Section> sections_;

    /**
     * One setting.
     *
     * <p>{@code key}: the full config key, e.g. {@code espresso.profile.kill-switch}.
     * {@code label}: what it is, in words. {@code value}: its value, formatted for reading.
     * {@code source}: where the value came from: "default", the config file's name (e.g.
     * "espresso.conf"), or "system properties".
     */
    public record Setting(
            String key,
            String label,
            String value,
            String source) {

        public Setting {
            checkNotNull(key, "Key cannot be null.");
            checkNotNull(label, "Label cannot be null.");
            checkNotNull(value, "Value cannot be null.");
            checkNotNull(source, "Source cannot be null.");
        }

    }

    /**
     * A group of settings.
     *
     * <p>{@code name}: the group's name. {@code settings}: its settings.
     */
    public record Section(
            String name,
            List<Setting> settings) {

        public Section {
            checkNotNull(name, "Name cannot be null.");
            checkNotNull(settings, "Settings cannot be null.");
        }

    }

    @Injectable
    public ConfigSummary(
            final EspressoConfig espressoConfig,
            final IkeConfig ike,
            final NetworkConfig network,
            final ProfileConfig profile,
            final ClientsConfig clients) {
        config_ = espressoConfig.getEspressoConfig();
        final int gateway = network.getPool().network() + 1;
        final ConfigValue clientsValue = config_.getValue("clients");
        sections_ = ImmutableList.of(
                new Section("Profiles", ImmutableList.of(
                        setting("profile.remote-address", "Devices connect to", profile.getRemoteAddress()),
                        setting("profile.display-name", "Name in Settings", profile.getDisplayName()),
                        setting("profile.encryption", "Encryption", profile.getEncryption()),
                        setting("profile.on-demand", "Connect On Demand",
                                onDemand(profile.isOnDemand(), clients.getClients())),
                        setting("profile.dead-peer-detection", "Dead peer detection",
                                deadPeerDetection(profile.getDeadPeerDetection())),
                        setting("profile.kill-switch", "Kill switch", perDevice(profile.isKillSwitch(),
                                clients.getClients(), ClientsConfig.Client::killSwitch)),
                        setting("profile.kill-switch-allow-lan", "Kill switch lets the LAN bypass",
                                onOff(profile.isKillSwitchAllowLan())
                                        + " (applies only where the kill switch is on)"),
                        setting("profile.cellular-fallback", "Second tunnel over cellular (iPhone)",
                                perDevice(profile.isCellularFallback(), clients.getClients(),
                                        ClientsConfig.Client::cellularFallback)))),
                new Section("Tunnel", ImmutableList.of(
                        setting("network.routes", "Routes", routes(network.getRoutes())),
                        setting("network.pool", "Address pool",
                                network.getPool() + " (gateway " + Ipv4.format(gateway) + ")"),
                        setting("network.dns", "DNS forwarded to", dns(config_.getString("network.dns"),
                                network.getDnsUpstream())),
                        setting("network.dns-client-subnet", "Devices named in their DNS (EDNS Client Subnet)",
                                onOff(network.isDnsClientSubnet())),
                        setting("network.admin.enabled", "Admin API over the VPN", network.isAdminEnabled()
                                ? "on: http://" + Ipv4.format(gateway) + "/espresso/" : OFF),
                        setting("network.forwards", "Forwarded ports", forwards(network.getForwards())),
                        setting("network.tcp-mss", "TCP MSS", network.getTcpMss() + " bytes"),
                        setting("clients", "Devices", clients.getClients().size() + " configured"),
                        new Setting(PREFIX + "clients[*].ppk", "Post-quantum PPK", ppks(clients.getClients()),
                                source(clientsValue.origin())))),
                new Section("IKE", ImmutableList.of(
                        setting("ike.server-id", "Server identity", ike.getServerId()),
                        setting("ike.bind", "IKE listener", address(ike.getBindAddress())),
                        setting("ike.nat-t-bind", "NAT-T and ESP listener", address(ike.getNatTraversalBindAddress())),
                        setting("ike.mobike", "MOBIKE", onOff(ike.isMobike())),
                        setting("ike.idle-timeout", "Idle clients removed after", raw("ike.idle-timeout")),
                        setting("ike.cookie-threshold", "COOKIEs past", ike.getCookieThreshold() + " half-open SAs"),
                        setting("ike.half-open-limit", "Half-open SAs, at most",
                                String.valueOf(ike.getHalfOpenLimit())),
                        setting("ike.half-open-per-address", "Half-open SAs per network (/24 or /64)",
                                String.valueOf(ike.getHalfOpenPerAddress())),
                        setting("ike.half-open-timeout", "Half-open SAs expire after", raw("ike.half-open-timeout")))),
                new Section("Limits and timeouts", ImmutableList.of(
                        setting("network.threads", "Tunnel threads", threads(network.getThreads())),
                        setting("network.transport", "Socket transport",
                                network.isNativeTransport() ? "auto (epoll where available)" : "nio"),
                        setting("network.max-flows-per-client", "Flows per device, at most",
                                String.valueOf(network.getMaxFlowsPerClient())),
                        setting("network.max-tcp-flows", "TCP flows in all, at most",
                                String.valueOf(network.getMaxTcpFlows())),
                        setting("network.max-tcp-flows-share", "Share of those for one device alone, at most",
                                raw("network.max-tcp-flows-share")),
                        setting("network.max-buffered-bytes", "TCP buffer memory, at most",
                                raw("network.max-buffered-bytes")),
                        setting("network.max-buffered-bytes-per-device", "TCP buffer memory per device, at most",
                                raw("network.max-buffered-bytes-per-device")),
                        setting("network.connect-timeout", "Connect timeout", raw("network.connect-timeout")),
                        setting("network.tcp-idle-timeout", "Idle TCP flows closed after",
                                raw("network.tcp-idle-timeout")),
                        setting("network.udp-idle-timeout", "Idle UDP flows closed after",
                                raw("network.udp-idle-timeout")),
                        setting("network.dns-idle-timeout", "Idle DNS flows closed after",
                                raw("network.dns-idle-timeout")))),
                new Section("Kept across restarts", ImmutableList.of(
                        setting("state.dir", "Saved in", raw("state.dir").isBlank() ? "nowhere: off"
                                : raw("state.dir")),
                        setting("state.save-interval", "Saved every", raw("state.save-interval")))));
    }

    public List<Section> getSections() {
        return sections_;
    }

    /* package */ static String source(
            final ConfigOrigin origin) {
        if (DEFAULTS_RESOURCE.equals(origin.resource())) {
            return DEFAULT;
        }

        if (origin.filename() != null) {
            return Path.of(origin.filename()).getFileName().toString();
        }

        return origin.resource() != null ? origin.resource() : origin.description();
    }

    /* package */ static String threads(
            final int threads) {
        return threads == 1 ? "1 (everything on one thread)"
                : threads + " (1 main, " + (threads - 1) + " encrypting)";
    }

    /* package */ static String onDemand(
            final boolean defaultOnDemand,
            final List<ClientsConfig.Client> clients) {
        return perDevice(defaultOnDemand, clients, ClientsConfig.Client::onDemand);
    }

    /**
     * A setting's default, and the devices that set their own differently, e.g. "off; on for
     * iphone".
     *
     * <p>{@code own}: a device's own setting, or null if it follows the default.
     */
    /* package */ static String perDevice(
            final boolean defaultValue,
            final List<ClientsConfig.Client> clients,
            final Function<ClientsConfig.Client, Boolean> own) {
        final List<String> on = clients.stream()
                .filter(c -> Boolean.TRUE.equals(own.apply(c)) && !defaultValue)
                .map(ClientsConfig.Client::id)
                .collect(ImmutableList.toImmutableList());
        final List<String> off = clients.stream()
                .filter(c -> Boolean.FALSE.equals(own.apply(c)) && defaultValue)
                .map(ClientsConfig.Client::id)
                .collect(ImmutableList.toImmutableList());

        return onOff(defaultValue)
                + (on.isEmpty() ? "" : "; on for " + String.join(", ", on))
                + (off.isEmpty() ? "" : "; off for " + String.join(", ", off));
    }

    /* package */ static String ppks(
            final List<ClientsConfig.Client> clients) {
        final long withPpk = clients.stream().filter(c -> c.ppk() != null).count();
        if (withPpk == 0) {
            return OFF;
        }

        final long required = clients.stream().filter(c -> c.ppk() != null && c.ppkRequired()).count();
        return withPpk + " of " + clients.size() + " devices (" + required + " required)";
    }

    /* package */ static String deadPeerDetection(
            final ProfileConfig.DeadPeerDetection rate) {
        return rate.getInterval()
                .map(interval -> rate.getProfileValue() + " (every " + minutes(interval) + ")")
                .orElse(rate.getProfileValue() + " (never checks)");
    }

    /* package */ static String routes(
            final List<Cidr> routes) {
        final String listed = routes.stream().map(Cidr::toString).collect(Collectors.joining(", "));
        return routes.stream().anyMatch(route -> route.prefixLength() == 0)
                ? "full tunnel (" + listed + ")"
                : "split tunnel: " + listed + ", plus the pool";
    }

    private static String forwards(
            final List<NetStack.Forward> forwards) {
        if (forwards.isEmpty()) {
            return "none";
        }

        return forwards.stream()
                .map(f -> f.port() + " → " + f.target().getAddress().getHostAddress() + ":" + f.target().getPort()
                        + (f.clients().isEmpty() ? "" : " (" + String.join(", ", f.clients()) + ")"))
                .collect(Collectors.joining(", "));
    }

    private Setting setting(
            final String path,
            final String label,
            final String value) {
        final ConfigValue configValue = config_.getValue(path);
        return new Setting(PREFIX + path, label, value, source(configValue.origin()));
    }

    /**
     * The value as written, e.g. "30m" for a duration or "32m" for a size.
     */
    private String raw(
            final String path) {
        return config_.getString(path);
    }

    private static String onOff(
            final boolean value) {
        return value ? ON : OFF;
    }

    private static String minutes(
            final Duration interval) {
        final long minutes = interval.toMinutes();
        return minutes == 1 ? "minute" : minutes + " minutes";
    }

    private static String dns(
            final String configured,
            final InetSocketAddress upstream) {
        final String resolved = address(upstream);
        return "system".equals(configured) ? resolved + " (from /etc/resolv.conf)" : resolved;
    }

    private static String address(
            final InetSocketAddress address) {
        final String host = address.getAddress() != null
                ? InetAddresses.toAddrString(address.getAddress()) : address.getHostString();
        return (host.contains(":") ? "[" + host + "]" : host) + ":" + address.getPort();
    }

}
