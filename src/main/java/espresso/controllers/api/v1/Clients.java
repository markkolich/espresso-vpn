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

import com.google.common.collect.ImmutableList;
import com.kolich.security.encrypt.SecretKeys;
import curacao.annotations.Controller;
import curacao.annotations.Injectable;
import curacao.annotations.Route;
import curacao.annotations.parameters.Path;
import curacao.entities.CuracaoEntity;
import espresso.components.EspressoJacksonObjectMapper;
import espresso.components.clients.ClientsConfig;
import espresso.components.ike.IkeConfig;
import espresso.components.profile.ProfileConfig;
import espresso.controllers.api.AbstractApiController;
import espresso.entities.api.response.ApiResponseEntity;
import espresso.entities.api.response.MobileConfigEntity;
import espresso.entities.api.response.v1.ClientsResponse;
import espresso.profile.MobileConfig;

import java.util.List;
import java.util.Optional;

import static curacao.annotations.Route.Method.GET;
import static curacao.core.servlet.HttpStatus.SC_NOT_FOUND;

/**
 * Client provisioning.
 *
 * <pre>
 *   curl http://localhost:8080/espresso/api/v1/psk                                  # a new pre-shared key
 *   curl http://localhost:8080/espresso/api/v1/clients                              # configured client ids
 *   curl -o iphone.mobileconfig http://localhost:8080/espresso/api/v1/clients/iphone/mobileconfig
 * </pre>
 *
 * <p>A profile contains its client's key, so these routes live on the admin API, which listens
 * on localhost only by default and which VPN clients cannot reach through the tunnel.
 */
@Controller
public final class Clients extends AbstractApiController {

    private final ClientsConfig clientsConfig_;
    private final IkeConfig ikeConfig_;
    private final ProfileConfig profileConfig_;

    @Injectable
    public Clients(
            final EspressoJacksonObjectMapper espressoJacksonObjectMapper,
            final ClientsConfig clientsConfig,
            final IkeConfig ikeConfig,
            final ProfileConfig profileConfig) {
        super(espressoJacksonObjectMapper);
        clientsConfig_ = clientsConfig;
        ikeConfig_ = ikeConfig;
        profileConfig_ = profileConfig;
    }

    /**
     * A new random 256-bit pre-shared key, for a new entry in {@code espresso.clients}. Nothing
     * is stored: add it to the config and restart.
     */
    @Route(value = "^/api/v1/psk$",
            methods = GET)
    public ApiResponseEntity<ClientsResponse.Psk> psk() {
        return ok(new ClientsResponse.Psk(SecretKeys.toBase64(SecretKeys.random())));
    }

    @Route(value = "^/api/v1/clients$",
            methods = GET)
    public ApiResponseEntity<ClientsResponse> clients() {
        final List<String> ids = clientsConfig_.getClients().stream()
                .map(ClientsConfig.Client::id)
                .collect(ImmutableList.toImmutableList());
        return ok(new ClientsResponse(ids, ikeConfig_.getServerId(), profileConfig_.getRemoteAddress()));
    }

    /**
     * The client's iOS/macOS profile. AirDrop it to the device (or open it there) and install it
     * in Settings.
     */
    @Route(value = "^/api/v1/clients/(?<id>[^/]+)/mobileconfig$",
            methods = GET)
    public CuracaoEntity mobileconfig(
            @Path("id") final String id) {
        final Optional<ClientsConfig.Client> client = clientsConfig_.find(id);
        if (client.isEmpty()) {
            return status(SC_NOT_FOUND, new ClientsResponse.Error("No client '" + id + "' in espresso.clients"));
        }
        final MobileConfig profile = new MobileConfig(
                profileConfig_.getDisplayName(),
                profileConfig_.getRemoteAddress(),
                ikeConfig_.getServerId(),
                client.get().id(),
                client.get().psk(),
                profileConfig_.getEncryption());
        return new MobileConfigEntity(profile.toXml());
    }

}
