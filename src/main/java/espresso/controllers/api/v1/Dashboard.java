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

import curacao.annotations.Controller;
import curacao.annotations.Injectable;
import curacao.annotations.Route;
import curacao.annotations.parameters.Path;
import curacao.entities.CuracaoEntity;
import espresso.components.EspressoJacksonObjectMapper;
import espresso.components.views.View;
import espresso.components.views.Views;
import espresso.components.vpn.VpnServer;
import espresso.controllers.api.AbstractApiController;
import espresso.engine.metrics.ThroughputMeter;
import espresso.entities.api.response.ApiResponseEntity;
import espresso.entities.api.response.v1.ClientsResponse;
import espresso.filters.AllowedHostFilter;
import espresso.filters.ApiAuthenticationFilter;
import espresso.util.PathSegments;

import java.util.Optional;

import static curacao.annotations.Route.Method.GET;
import static curacao.core.servlet.HttpStatus.SC_NOT_FOUND;

/**
 * The status pages as JSON: each route serves the record its page draws ({@link View}). The Vue
 * front end in {@code src/main/webapp} renders the pages from these, and anything else that
 * reads them sees exactly what the pages show. Numbers come formatted for display, and
 * charts as SVG path data for the chart size each record names; the raw numbers behind them are
 * in {@code /api/v1/clients/{id}/activity}.
 *
 * <pre>
 *   curl -u foobar http://localhost:8080/espresso/api/v1/overview
 *   curl -u foobar http://localhost:8080/espresso/api/v1/throughput
 *   curl -u foobar http://localhost:8080/espresso/api/v1/devices
 *   curl -u foobar http://localhost:8080/espresso/api/v1/devices/iphone
 *   curl -u foobar http://localhost:8080/espresso/api/v1/devices/iphone/connections
 *   curl -u foobar http://localhost:8080/espresso/api/v1/activity
 *   curl -u foobar http://localhost:8080/espresso/api/v1/diagnostics
 * </pre>
 *
 * <p>The configuration page's JSON is {@code /api/v1/config}.
 */
@Controller
public final class Dashboard extends AbstractApiController {

    private final Views views_;
    private final VpnServer vpnServer_;

    @Injectable
    public Dashboard(
            final EspressoJacksonObjectMapper espressoJacksonObjectMapper,
            final Views views,
            final VpnServer vpnServer) {
        super(espressoJacksonObjectMapper);
        views_ = views;
        vpnServer_ = vpnServer;
    }

    @Route(value = "^/api/v1/overview$",
            methods = GET,
            filters = {AllowedHostFilter.class, ApiAuthenticationFilter.class})
    public ApiResponseEntity<View.Overview> overview() throws Exception {
        return ok(views_.overview());
    }

    /**
     * Every device's traffic together, each second of the last minute in bits per second, oldest
     * first: the overview's live chart, which draws them itself and so takes plain numbers.
     */
    @Route(value = "^/api/v1/throughput$",
            methods = GET,
            filters = {AllowedHostFilter.class, ApiAuthenticationFilter.class})
    public ApiResponseEntity<ThroughputMeter.Live> throughput() throws Exception {
        return ok(vpnServer_.getLiveThroughput());
    }

    @Route(value = "^/api/v1/devices$",
            methods = GET,
            filters = {AllowedHostFilter.class, ApiAuthenticationFilter.class})
    public ApiResponseEntity<View.Devices> devices() throws Exception {
        return ok(views_.devices());
    }

    @Route(value = "^/api/v1/devices/(?<id>[^/]+)$",
            methods = GET,
            filters = {AllowedHostFilter.class, ApiAuthenticationFilter.class})
    public CuracaoEntity device(
            @Path("id") final String encodedId) throws Exception {
        final String id = PathSegments.decode(encodedId);
        final Optional<View.DeviceDetail> device = views_.device(id);
        if (device.isEmpty()) {
            return status(SC_NOT_FOUND, new ClientsResponse.Error("No client '" + id + "' in espresso.clients"));
        }

        return ok(device.get());
    }

    /**
     * The device's connections open right now, as its page's live table shows them.
     */
    @Route(value = "^/api/v1/devices/(?<id>[^/]+)/connections$",
            methods = GET,
            filters = {AllowedHostFilter.class, ApiAuthenticationFilter.class})
    public CuracaoEntity connections(
            @Path("id") final String encodedId) throws Exception {
        final String id = PathSegments.decode(encodedId);
        final Optional<View.OpenConnections> connections = views_.connections(id);
        if (connections.isEmpty()) {
            return status(SC_NOT_FOUND, new ClientsResponse.Error("No client '" + id + "' in espresso.clients"));
        }

        return ok(connections.get());
    }

    @Route(value = "^/api/v1/activity$",
            methods = GET,
            filters = {AllowedHostFilter.class, ApiAuthenticationFilter.class})
    public ApiResponseEntity<View.ActivityLog> activity() throws Exception {
        return ok(views_.activity());
    }

    @Route(value = "^/api/v1/forwarding$",
            methods = GET,
            filters = {AllowedHostFilter.class, ApiAuthenticationFilter.class})
    public ApiResponseEntity<View.Forwarding> forwarding() throws Exception {
        return ok(views_.forwarding());
    }

    @Route(value = "^/api/v1/diagnostics$",
            methods = GET,
            filters = {AllowedHostFilter.class, ApiAuthenticationFilter.class})
    public ApiResponseEntity<View.Diagnostics> diagnostics() throws Exception {
        return ok(views_.diagnostics());
    }

}
