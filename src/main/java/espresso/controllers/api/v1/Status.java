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

import com.kolich.buildversion.BuildVersion;
import curacao.annotations.Controller;
import curacao.annotations.Injectable;
import curacao.annotations.Route;
import espresso.components.EspressoJacksonObjectMapper;
import espresso.components.config.ConfigSummary;
import espresso.components.vpn.VpnServer;
import espresso.controllers.api.AbstractApiController;
import espresso.entities.api.response.ApiResponseEntity;
import espresso.entities.api.response.v1.StatusResponse;
import espresso.filters.AllowedHostFilter;
import espresso.filters.ApiAuthenticationFilter;

import static curacao.annotations.Route.Method.GET;

@Controller
public final class Status extends AbstractApiController {

    private final VpnServer vpnServer_;
    private final ConfigSummary configSummary_;

    @Injectable
    public Status(
            final EspressoJacksonObjectMapper espressoJacksonObjectMapper,
            final VpnServer vpnServer,
            final ConfigSummary configSummary) {
        super(espressoJacksonObjectMapper);
        vpnServer_ = vpnServer;
        configSummary_ = configSummary;
    }

    @Route(value = "^/api/v1/status$",
            methods = GET,
            filters = {AllowedHostFilter.class, ApiAuthenticationFilter.class})
    public ApiResponseEntity<StatusResponse> status() throws Exception {
        final BuildVersion buildVersion = BuildVersion.getInstance();

        return ok(new StatusResponse(
                buildVersion.getVersion(),
                buildVersion.getBuildNumber(),
                new StatusResponse.Ike(
                        vpnServer_.getListenAddress().toString(),
                        vpnServer_.getNatTraversalListenAddress().toString(),
                        vpnServer_.getStats())));
    }

    /**
     * How the server is configured: what profiles hand out, the tunnel, IKE, and the limits,
     * each setting with where its value came from ("default" or the config file). No keys.
     */
    @Route(value = "^/api/v1/config$",
            methods = GET,
            filters = {AllowedHostFilter.class, ApiAuthenticationFilter.class})
    public ApiResponseEntity<StatusResponse.Configuration> config() {
        return ok(new StatusResponse.Configuration(configSummary_.getSections()));
    }

    /**
     * Every client's connections and failed authentications since startup, and those of
     * unknown identities, newest first. Kept in memory only.
     */
    @Route(value = "^/api/v1/events$",
            methods = GET,
            filters = {AllowedHostFilter.class, ApiAuthenticationFilter.class})
    public ApiResponseEntity<StatusResponse.Events> events() throws Exception {
        return ok(new StatusResponse.Events(vpnServer_.getRecentEvents(Integer.MAX_VALUE)));
    }

    @Route(value = "^/api/v1/sas$",
            methods = GET,
            filters = {AllowedHostFilter.class, ApiAuthenticationFilter.class})
    public ApiResponseEntity<StatusResponse.Sas> sas() throws Exception {
        return ok(new StatusResponse.Sas(vpnServer_.listSas()));
    }

}
