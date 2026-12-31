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

package espresso.controllers.api.v1;

import com.google.common.collect.ImmutableList;
import com.kolich.security.encrypt.SecretKeys;
import curacao.annotations.Controller;
import curacao.annotations.Injectable;
import curacao.annotations.Route;
import curacao.annotations.parameters.Path;
import espresso.components.clients.ClientsConfig;
import espresso.components.ike.IkeConfig;
import espresso.components.profile.MobileConfig;
import espresso.components.profile.ProfileConfig;
import espresso.components.vpn.VpnServer;
import espresso.controllers.AbstractController;
import espresso.engine.metrics.Activity;
import espresso.entities.api.response.MobileConfigEntity;
import espresso.entities.api.response.v1.ClientsResponse;
import espresso.exceptions.api.ApiNotFoundException;
import espresso.util.PathSegments;

import java.util.List;
import java.util.Optional;

import static curacao.annotations.Route.Method.DELETE;
import static curacao.annotations.Route.Method.GET;
import static curacao.annotations.Route.Method.PUT;

/**
 * Client provisioning, and disabling and enabling clients.
 *
 * <pre>
 *   curl http://localhost:8080/espresso/api/v1/psk                                  # a new pre-shared key
 *   curl http://localhost:8080/espresso/api/v1/clients                              # configured client ids
 *   curl -o iphone.mobileconfig http://localhost:8080/espresso/api/v1/clients/iphone/mobileconfig
 *   curl -X PUT http://localhost:8080/espresso/api/v1/clients/iphone/disabled       # disable
 *   curl -X DELETE http://localhost:8080/espresso/api/v1/clients/iphone/disabled    # enable again
 * </pre>
 *
 * <p>A profile contains its client's key, so these routes live on the admin API, which listens
 * on localhost only by default. Devices on the VPN can reach it through the gateway unless
 * {@code espresso.network.admin.enabled} is false.
 */
@Controller
public final class Clients extends AbstractController {

    private final ClientsConfig clientsConfig_;
    private final IkeConfig ikeConfig_;
    private final ProfileConfig profileConfig_;
    private final VpnServer vpnServer_;

    @Injectable
    public Clients(
            final ClientsConfig clientsConfig,
            final IkeConfig ikeConfig,
            final ProfileConfig profileConfig,
            final VpnServer vpnServer) {
        clientsConfig_ = clientsConfig;
        ikeConfig_ = ikeConfig;
        profileConfig_ = profileConfig;
        vpnServer_ = vpnServer;
    }

    /**
     * A new random 256-bit pre-shared key, for a new entry in {@code espresso.clients}. Nothing
     * is stored: add it to the config and restart.
     */
    @Route(value = "^/api/v1/psk$",
            methods = GET)
    public ClientsResponse.Psk psk() {
        return new ClientsResponse.Psk(SecretKeys.toBase64(SecretKeys.random()));
    }

    @Route(value = "^/api/v1/clients$",
            methods = GET)
    public ClientsResponse clients() {
        final List<String> ids = clientsConfig_.getClients().stream()
                .map(ClientsConfig.Client::id)
                .collect(ImmutableList.toImmutableList());
        return new ClientsResponse(ids, ikeConfig_.getServerId(), profileConfig_.getRemoteAddress());
    }

    /**
     * The client's activity since startup: traffic totals, the last 24 hours of traffic in
     * one-minute buckets (oldest first), and its connection log (newest first). Kept in memory
     * only, so it starts empty after a restart.
     */
    @Route(value = "^/api/v1/clients/(?<id>[^/]+)/activity$",
            methods = GET)
    public ClientsResponse.ClientActivity activity(
            @Path("id") final String encodedId) throws Exception {
        final String id = PathSegments.decode(encodedId);
        final Optional<Activity.ClientSnapshot> activity = vpnServer_.getActivity(id);
        if (activity.isEmpty()) {
            throw new ApiNotFoundException("No client '" + id + "' in espresso.clients");
        }

        return new ClientsResponse.ClientActivity(activity.get());
    }

    /**
     * Disables the client: it is disconnected at once and refused, however right its keys, until
     * enabled again or Espresso restarts.
     *
     * <p>A web page a device visits can't do this. Only PUT and DELETE change it, which a browser
     * won't send to another site without a CORS preflight that Espresso never allows. And
     * {@code AllowedHostFilter} refuses a request addressed to any host but its allowed ones, which
     * stops a page that points its own host name at the gateway (DNS rebinding) to get around that.
     */
    @Route(value = "^/api/v1/clients/(?<id>[^/]+)/disabled$",
            methods = PUT)
    public ClientsResponse.Enabled disable(
            @Path("id") final String encodedId) throws Exception {
        return setEnabled(encodedId, false);
    }

    /**
     * Enables the client again: it may connect (with on-demand, it soon does).
     */
    @Route(value = "^/api/v1/clients/(?<id>[^/]+)/disabled$",
            methods = DELETE)
    public ClientsResponse.Enabled enable(
            @Path("id") final String encodedId) throws Exception {
        return setEnabled(encodedId, true);
    }

    /**
     * The client's iOS/macOS profile. AirDrop it to the device (or open it there) and install it
     * in Settings.
     */
    @Route(value = "^/api/v1/clients/(?<id>[^/]+)/mobileconfig$",
            methods = GET)
    public MobileConfigEntity getMobileConfigForClient(
            @Path("id") final String encodedId) {
        final String id = PathSegments.decode(encodedId);
        final Optional<ClientsConfig.Client> client = clientsConfig_.find(id);
        if (client.isEmpty()) {
            throw new ApiNotFoundException("No client '" + id + "' in espresso.clients");
        }

        final String deadPeerDetectionRate = profileConfig_.getDeadPeerDetection().getProfileValue();
        final byte[] ppk = client.get().ppkBytes().orElse(null);
        final MobileConfig profile = new MobileConfig(
                profileConfig_.getDisplayName(),
                profileConfig_.getRemoteAddress(),
                ikeConfig_.getServerId(),
                client.get().id(),
                client.get().psk(),
                profileConfig_.getEncryption(),
                client.get().isOnDemand(profileConfig_.isOnDemand()),
                deadPeerDetectionRate,
                client.get().isKillSwitch(profileConfig_.isKillSwitch()),
                profileConfig_.isKillSwitchAllowLan(),
                client.get().isCellularFallback(profileConfig_.isCellularFallback()),
                ppk,
                client.get().ppkRequired());

        return new MobileConfigEntity(client.get().id(), profile.toXml());
    }

    private ClientsResponse.Enabled setEnabled(
            final String encodedId,
            final boolean enabled) throws Exception {
        final String id = PathSegments.decode(encodedId);
        final Optional<ClientsConfig.Client> client = clientsConfig_.find(id);
        if (client.isEmpty()) {
            throw new ApiNotFoundException("No client '" + id + "' in espresso.clients");
        }

        return new ClientsResponse.Enabled(client.get().id(),
                vpnServer_.setEnabled(client.get().id(), enabled));
    }

}
