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

package espresso.controllers;

import curacao.annotations.Controller;
import curacao.annotations.Injectable;
import curacao.annotations.Route;
import curacao.annotations.parameters.Path;
import curacao.freemarker.entities.FreeMarkerContent;
import espresso.components.config.ConfigSummary;
import espresso.components.freemarker.EspressoFreeMarkerContent;
import espresso.components.views.View;
import espresso.components.views.Views;
import espresso.entities.api.response.v1.StatusResponse;
import espresso.util.PathSegments;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.Optional;

import static curacao.annotations.Route.Method.GET;
import static curacao.core.servlet.HttpStatus.SC_NOT_FOUND;
import static curacao.core.servlet.HttpStatus.SC_OK;

/**
 * The status pages, under one navigation bar: an overview (devices with their traffic, recent
 * activity, and any warnings), each device in detail, the full activity log, the configuration,
 * and diagnostics (the server and its counters). Like the rest of the admin API they listen on
 * localhost, and devices on the VPN reach them through the gateway
 * ({@code http://192.168.3.1/espresso/}, say), so they link to each client's profile.
 *
 * <p>Each page renders one record, {@code view} in its template: the same one its JSON serves
 * ({@link Views}, {@code controllers/api/v1/Dashboard}), with everything already formatted, so
 * the templates do no formatting.
 */
@Controller
public final class Index {

    /**
     * Where the pages live; absolute, so links work from any page, through the VPN's gateway
     * too.
     */
    private static final String BASE = "/espresso/";

    private static final DateTimeFormatter TIMESTAMP = DateTimeFormatter.ofPattern("HH:mm:ss", Locale.US)
            .withZone(ZoneId.systemDefault());

    private final Views views_;
    private final ConfigSummary configSummary_;

    @Injectable
    public Index(
            final Views views,
            final ConfigSummary configSummary) {
        views_ = views;
        configSummary_ = configSummary;
    }

    @Route(value = "^/$",
            methods = GET)
    public FreeMarkerContent overview() throws Exception {
        return page("templates/overview.ftl", "overview", "Espresso VPN", SC_OK)
                .withAttr("view", views_.overview())
                .build();
    }

    @Route(value = "^/devices$",
            methods = GET)
    public FreeMarkerContent devices() throws Exception {
        return page("templates/devices.ftl", "devices", "Devices · Espresso VPN", SC_OK)
                .withAttr("view", views_.devices())
                .build();
    }

    @Route(value = "^/devices/(?<id>[^/]+)$",
            methods = GET)
    public FreeMarkerContent device(
            @Path("id") final String encodedId) throws Exception {
        final String id = PathSegments.decode(encodedId);
        final Optional<View.DeviceDetail> device = views_.device(id);
        if (device.isEmpty()) {
            return page("templates/device.ftl", "devices", "Not found · Espresso VPN", SC_NOT_FOUND)
                    .withAttr("missing", id)
                    .build();
        }
        return page("templates/device.ftl", "devices", id + " · Espresso VPN", SC_OK)
                .withAttr("view", device.get())
                .build();
    }

    /**
     * The device's open connections, as the table its page shows: the page fetches this every
     * couple of seconds to keep the table live.
     */
    @Route(value = "^/devices/(?<id>[^/]+)/connections$",
            methods = GET)
    public FreeMarkerContent connections(
            @Path("id") final String encodedId) throws Exception {
        final String id = PathSegments.decode(encodedId);
        final Optional<View.OpenConnections> connections = views_.connections(id);
        final FreeMarkerContent.Builder fragment = EspressoFreeMarkerContent.newHtmlBuilder(
                "templates/connections-fragment.ftl", connections.isPresent() ? SC_OK : SC_NOT_FOUND);
        return connections.isPresent() ? fragment.withAttr("view", connections.get()).build()
                : fragment.withAttr("missing", id).build();
    }

    @Route(value = "^/activity$",
            methods = GET)
    public FreeMarkerContent activity() throws Exception {
        return page("templates/activity.ftl", "activity", "Activity · Espresso VPN", SC_OK)
                .withAttr("view", views_.activity())
                .build();
    }

    /**
     * The configuration, from the same record as {@code /api/v1/config}.
     */
    @Route(value = "^/config$",
            methods = GET)
    public FreeMarkerContent config() {
        return page("templates/config.ftl", "config", "Configuration · Espresso VPN", SC_OK)
                .withAttr("view", new StatusResponse.Configuration(configSummary_.getSections()))
                .build();
    }

    @Route(value = "^/diagnostics$",
            methods = GET)
    public FreeMarkerContent diagnostics() throws Exception {
        return page("templates/diagnostics.ftl", "diagnostics", "Diagnostics · Espresso VPN", SC_OK)
                .withAttr("view", views_.diagnostics())
                .build();
    }

    private static FreeMarkerContent.Builder page(
            final String template,
            final String active,
            final String title,
            final int status) {
        return EspressoFreeMarkerContent.newHtmlBuilder(template, status)
                .withAttr("base", BASE)
                .withAttr("active", active)
                .withAttr("title", title)
                .withAttr("now", TIMESTAMP.format(Instant.now()));
    }

}
