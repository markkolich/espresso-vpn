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

import com.kolich.buildversion.BuildVersion;
import curacao.annotations.Controller;
import curacao.annotations.Injectable;
import curacao.annotations.Route;
import espresso.components.config.ConfigSummary;
import espresso.components.vpn.VpnServer;
import espresso.controllers.AbstractController;
import espresso.entities.api.response.v1.StatusResponse;

import static curacao.annotations.Route.Method.GET;

@Controller
public final class Status extends AbstractController {

    private final VpnServer vpnServer_;
    private final ConfigSummary configSummary_;

    @Injectable
    public Status(
            final VpnServer vpnServer,
            final ConfigSummary configSummary) {
        vpnServer_ = vpnServer;
        configSummary_ = configSummary;
    }

    @Route(value = "^/api/v1/status$",
            methods = GET)
    public StatusResponse status() throws Exception {
        final BuildVersion buildVersion = BuildVersion.getInstance();
        final StatusResponse.Ike ike = new StatusResponse.Ike(
                vpnServer_.getListenAddress().toString(),
                vpnServer_.getNatTraversalListenAddress().toString(),
                vpnServer_.getStats());

        return new StatusResponse(buildVersion.getVersion(), buildVersion.getBuildNumber(), ike);
    }

    /**
     * How the server is configured: what profiles hand out, the tunnel, IKE, and the limits,
     * each setting with where its value came from ("default" or the config file). No keys.
     */
    @Route(value = "^/api/v1/config$",
            methods = GET)
    public StatusResponse.Configuration config() {
        return new StatusResponse.Configuration(configSummary_.getSections());
    }

    /**
     * Every client's connections and failed authentications since startup, and those of
     * unknown identities, newest first. Kept in memory only.
     */
    @Route(value = "^/api/v1/events$",
            methods = GET)
    public StatusResponse.Events events() throws Exception {
        return new StatusResponse.Events(vpnServer_.getRecentEvents(Integer.MAX_VALUE));
    }

    @Route(value = "^/api/v1/sas$",
            methods = GET)
    public StatusResponse.Sas sas() throws Exception {
        return new StatusResponse.Sas(vpnServer_.listSas());
    }

}
