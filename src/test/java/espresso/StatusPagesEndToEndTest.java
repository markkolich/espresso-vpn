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

package espresso;

import com.fasterxml.jackson.databind.JsonNode;
import com.google.common.collect.ImmutableList;
import com.google.common.net.HttpHeaders;
import com.kolich.buildversion.BuildVersion;
import espresso.engine.metrics.ThroughputMeter;
import espresso.engine.net.Ipv4;
import org.junit.jupiter.api.Test;

import java.net.URLEncoder;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The status pages: one HTML page for every path outside the API, on which the Vue front end
 * (src/main/webapp) draws an overview, devices (and each device), activity, configuration and
 * diagnostics from the JSON API.
 */
public final class StatusPagesEndToEndTest extends AbstractEndToEndTest {

    /**
     * Where {@code vite build} writes its manifest; absent when the front end build was skipped.
     */
    private static final String VITE_MANIFEST = "src/main/webapp/static/app/manifest.json";

    private static final Pattern MODULE_SCRIPT =
            Pattern.compile("<script type=\"module\" src=\"(/espresso/static/app/assets/[^\"]+\\.js)\">");
    private static final Pattern STYLESHEET =
            Pattern.compile("<link rel=\"stylesheet\" href=\"(/espresso/static/app/assets/[^\"]+\\.css)\">");

    public StatusPagesEndToEndTest() {
        super("espresso-test.conf");
    }

    /**
     * The Vue router's history-mode URLs work on reload: each gets the page, which it then draws.
     */
    @Test
    public void everyPathOutsideTheApiGetsTheIndexPageTest() throws Exception {
        final String bob = URLEncoder.encode("bob@example.com", StandardCharsets.UTF_8);
        for (final String path : ImmutableList.of("/", "/devices", "/devices/dave", "/devices/" + bob,
                "/activity", "/config", "/diagnostics", "/foobar")) {
            final HttpResponse<String> page = getPage(path);
            assertEquals(200, page.statusCode(), path);
            assertTrue(page.headers().firstValue(HttpHeaders.CONTENT_TYPE).orElse("").startsWith("text/html"), path);
            assertTrue(page.body().contains("<title>Espresso VPN</title>"), path);
            assertTrue(page.body().contains("<div id=\"app\" data-context-path=\"/espresso\""), path);
            assertTrue(page.body().contains("data-build-number=\"" + BuildVersion.getInstance().getBuildNumber()
                    + "\""), path);
        }

        // The API, the metrics and the static files are not the page.
        assertFalse(get("/foobar").body().contains("id=\"app\""));
        assertFalse(getPage("/metrics").body().contains("id=\"app\""));
        assertEquals(404, getPage("/static/foobar.js").statusCode());
    }

    @Test
    public void theIndexPageLoadsTheBuiltFrontEndTest() throws Exception {
        final String page = getPage("/").body();
        if (!Files.exists(Paths.get(VITE_MANIFEST))) {
            assertTrue(page.contains("The front end has not been built"), page);
            return;
        }

        final Matcher script = MODULE_SCRIPT.matcher(page);
        assertTrue(script.find(), page);
        final String scriptPath = script.group(1).substring("/espresso".length());
        final HttpResponse<String> bundle = getPage(scriptPath);
        assertEquals(200, bundle.statusCode());
        assertTrue(bundle.headers().firstValue(HttpHeaders.CONTENT_TYPE).orElse("").contains("javascript"));
        final Matcher stylesheet = STYLESHEET.matcher(page);

        assertTrue(stylesheet.find(), page);
        final String stylesheetPath = stylesheet.group(1).substring("/espresso".length());
        assertEquals(200, getPage(stylesheetPath).statusCode());
    }

    @Test
    public void overviewStacksEveryDeviceWithItsChartTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("carol", "carol-test-key-0123456789abcdef");
            ping(phone, 1);
            final JsonNode overview = getJson("/overview");
            assertEquals(1L, overview.get("connected").asLong());
            assertEquals(5, overview.get("devices").size());
            final JsonNode first = overview.get("devices").get(0);

            assertEquals("carol", first.get("id").asText(), "connected devices first");
            assertEquals(Ipv4.format(phone.getVirtualIp()), first.get("virtualIp").asText());
            // Each device with its chart, drawn for the chart size the overview names.
            assertEquals(96, overview.get("chart").get("points").asInt());
            for (final JsonNode device : overview.get("devices")) {
                assertEquals(96, device.get("traffic").get("down").asText().split(" ").length, device.toString());
            }

            // Headline numbers: now and the peak, both ways.
            final ImmutableList.Builder<String> tiles = ImmutableList.builder();
            overview.get("tiles").forEach(tile -> tiles.add(text(tile, "label")));
            assertEquals(ImmutableList.of("Down now", "Up now", "Peak down", "Peak up"), tiles.build());
            // And every device together.
            assertTrue(overview.get("total").get("down").asText().length() > 0);
            assertTrue(overview.get("totalChart").get("height").asInt() > overview.get("chart").get("height").asInt());
            assertEquals("connected", overview.get("events").get(0).get("what").asText());
            phone.disconnect();
        }
    }

    @Test
    public void eachDeviceHasItsOwnPageTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("dave", "dave-test-key-0123456789abcdef");
            ping(phone, 1);
            final JsonNode dave = getJson("/devices/dave");
            assertTrue(dave.get("device").get("connected").asBoolean());
            assertEquals(Ipv4.format(phone.getVirtualIp()), dave.get("device").get("virtualIp").asText());
            assertEquals("ESTABLISHED", dave.get("sas").get(0).get("state").asText());
            assertEquals(288, dave.get("chart").get("points").asInt());
            assertEquals("connected", dave.get("events").get(0).get("what").asText(), "its activity");
            assertTrue(dave.get("openConnections").get("connected").asBoolean());
            assertTrue(getJson("/devices/dave/connections").get("connected").asBoolean(), "live");
            phone.disconnect();
        }

        // Ids that need escaping in a URL work too, and so do their profiles.
        final String bob = URLEncoder.encode("bob@example.com", StandardCharsets.UTF_8);
        assertEquals("bob@example.com", getJson("/devices/" + bob).get("device").get("id").asText());
        assertEquals(200, get("/clients/" + bob + "/mobileconfig").statusCode());
        final HttpResponse<String> missing = get("/devices/mallory");
        assertEquals(404, missing.statusCode());
        assertEquals("{\"error\":\"No client 'mallory' in espresso.clients\"}", missing.body());
        assertEquals("application/json;charset=utf-8",
                missing.headers().firstValue(HttpHeaders.CONTENT_TYPE).orElse(""));
        assertEquals(404, get("/devices/mallory/connections").statusCode());
    }

    @Test
    public void everyOtherPageServesItsViewAsJsonTest() throws Exception {
        assertEquals(5, getJson("/devices").get("devices").size());
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("carol", "carol-test-key-0123456789abcdef");
            phone.disconnect();
        }

        final JsonNode events = getJson("/activity").get("events");
        assertEquals("disconnected", events.get(0).get("what").asText(), "newest first");
        assertTrue(getJson("/config").get("sections").size() > 0);
        assertTrue(getJson("/diagnostics").get("server").size() > 0);
        assertTrue(getJson("/diagnostics").get("counters").size() > 0);

        final HttpResponse<String> throughput = get("/throughput");
        assertEquals("application/json;charset=utf-8",
                throughput.headers().firstValue(HttpHeaders.CONTENT_TYPE).orElse(""));
        // The meter's own record, not wrapped in another.
        final JsonNode live = MAPPER.readTree(throughput.body());
        assertEquals(ImmutableList.of("second", "down", "up"), ImmutableList.copyOf(live.fieldNames()));
        assertEquals(ThroughputMeter.LIVE_SECONDS, live.get("down").size());
        assertEquals(ThroughputMeter.LIVE_SECONDS, live.get("up").size());
        assertTrue(live.get("second").isNumber());
    }

    @Test
    public void servesStaticFilesTest() throws Exception {
        final HttpResponse<String> robots = getPage("/static/robots.txt");
        assertEquals(200, robots.statusCode());
        assertEquals("public,max-age=3600", robots.headers().firstValue(HttpHeaders.CACHE_CONTROL).orElse(""));
        // No directory listings, no missing files, and nothing from outside static/.
        final HttpResponse<String> directory = getPage("/static/");
        assertTrue(directory.statusCode() >= 400, "directory: " + directory.statusCode());
        assertFalse(directory.body().contains("robots.txt"), "no listing");
        assertEquals(404, getPage("/static/foobar.js").statusCode());
        final HttpResponse<String> outside = getPage("/static/%2e%2e/templates/index.ftl");

        assertTrue(outside.statusCode() >= 400, "outside: " + outside.statusCode());
        assertFalse(outside.body().contains("<#--"));
    }

}
