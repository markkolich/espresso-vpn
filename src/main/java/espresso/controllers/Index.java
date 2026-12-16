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
import curacao.core.servlet.ServletContext;
import curacao.freemarker.entities.FreeMarkerContent;
import espresso.components.freemarker.EspressoFreeMarkerContent;
import espresso.components.vite.ViteManifest;
import espresso.filters.AllowedHostFilter;
import espresso.filters.ApiAuthenticationFilter;

import static curacao.annotations.Route.Method.GET;

/**
 * The one HTML page: FreeMarker renders the shell (build version, context path, and the Vite
 * assets to load), then the Vue front end in {@code src/main/webapp} takes over and draws the
 * status pages from the JSON API ({@code controllers/api/v1/Dashboard}). Every path outside the
 * API, the Prometheus metrics and the static files gets this page, so the Vue router's
 * history-mode URLs ({@code /espresso/devices/iphone}, say) work on reload. Like the rest of the
 * admin API it listens on localhost, and devices on the VPN reach it through the gateway
 * ({@code http://10.77.0.1/espresso/}).
 */
@Controller
public final class Index {

    private static final String TEMPLATE_ATTR_CONTEXT_PATH = "contextPath";
    private static final String TEMPLATE_ATTR_VITE = "vite";

    private final String contextPath_;
    private final ViteManifest viteManifest_;

    @Injectable
    public Index(
            final ServletContext servletContext,
            final ViteManifest viteManifest) {
        contextPath_ = servletContext.getContextPath();
        viteManifest_ = viteManifest;
    }

    @Route(value = "^(?!/api/|/metrics$|/static/).*$",
            methods = GET,
            filters = {AllowedHostFilter.class, ApiAuthenticationFilter.class})
    public FreeMarkerContent index() {
        return EspressoFreeMarkerContent.newHtmlBuilder("templates/index.ftl")
                .withAttr(TEMPLATE_ATTR_CONTEXT_PATH, contextPath_)
                .withAttr(TEMPLATE_ATTR_VITE, viteManifest_.getAssets())
                .build();
    }

}
