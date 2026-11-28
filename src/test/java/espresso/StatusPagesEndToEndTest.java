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

package espresso;

import com.fasterxml.jackson.databind.JsonNode;
import com.google.common.net.HttpHeaders;
import com.kolich.buildversion.BuildVersion;
import espresso.engine.net.Ipv4;
import org.junit.jupiter.api.Test;

import java.net.URLEncoder;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The status pages: an overview, devices (and each device), activity, configuration and
 * diagnostics, under one navigation bar.
 */
public final class StatusPagesEndToEndTest extends AbstractEndToEndTest {

    public StatusPagesEndToEndTest() {
        super("espresso-test.conf");
    }

    @Test
    public void everyPageHasTheNavigationWithItselfSelected() throws Exception {
        assertPage("/", "Overview");
        assertPage("/devices", "Devices");
        assertPage("/activity", "Activity");
        assertPage("/config", "Configuration");
        assertPage("/diagnostics", "Diagnostics");
    }

    @Test
    public void overviewStacksEveryDeviceWithItsChart() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("carol", "carol-test-key-0123456789abcdef");
            ping(phone, 1);
            final String html = getPage("/").body();
            assertTrue(html.contains("1 of 5 devices connected"));
            // Connected devices first, each with its chart.
            assertTrue(html.indexOf("<strong>carol</strong>") < html.indexOf("<strong>alice</strong>"));
            assertEquals(5, count(html, "<svg class=\"chart\""));
            // Headline numbers first: now, both ways, and the peak.
            assertTrue(html.contains(">Down now<") && html.contains(">Up now<") && html.contains(">Peak, 24 hours<"));
            assertTrue(html.indexOf("class=\"tiles\"") < html.indexOf("<svg class=\"chart total\""));
            // And every device together, above them.
            assertTrue(html.contains("<strong>All devices</strong>"));
            assertTrue(html.indexOf("<svg class=\"chart total\"") < html.indexOf("<svg class=\"chart\""));
            assertTrue(html.contains("Recent activity"));
            phone.disconnect();
        }
    }

    @Test
    public void eachDeviceHasItsOwnPage() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("dave", "dave-test-key-0123456789abcdef");
            ping(phone, 1);
            final HttpResponse<String> page = getPage("/devices/dave");
            assertEquals(200, page.statusCode());
            final String html = page.body();
            assertTrue(html.contains("<title>dave · Espresso VPN</title>"));
            assertTrue(html.contains("<svg class=\"chart big\""));
            assertTrue(html.contains(Ipv4.format(phone.getVirtualIp())));
            assertTrue(html.contains(">connected<"), "its activity");
            assertTrue(html.contains("/espresso/api/v1/clients/dave/mobileconfig"));
            phone.disconnect();
        }
        // Ids that need escaping in a URL work too.
        final String bob = URLEncoder.encode("bob@example.com", StandardCharsets.UTF_8);
        assertTrue(getPage("/devices").body().contains("/espresso/devices/" + bob));
        assertEquals(200, getPage("/devices/" + bob).statusCode());
        assertEquals(200, get("/clients/" + bob + "/mobileconfig").statusCode(), "and its profile link");
        assertEquals(404, getPage("/devices/mallory").statusCode());
    }

    /**
     * Each page's JSON is the record the page renders: what one shows, the other says.
     */
    @Test
    public void everyPageServesItsViewAsJson() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("carol", "carol-test-key-0123456789abcdef");
            ping(phone, 1);
            final String virtualIp = Ipv4.format(phone.getVirtualIp());

            final JsonNode overview = getJson("/overview");
            assertEquals(1L, overview.get("connected").asLong());
            assertEquals(5, overview.get("devices").size());
            final JsonNode first = overview.get("devices").get(0);
            assertEquals("carol", first.get("id").asText(), "connected devices first");
            assertEquals(virtualIp, first.get("virtualIp").asText());
            assertEquals(96, overview.get("chart").get("points").asInt());
            assertEquals(96, first.get("traffic").get("down").asText().split(" ").length);
            final String page = getPage("/").body();
            assertTrue(page.contains(overview.get("totalDown").asText() + " down"));
            assertTrue(page.contains("points=\"" + first.get("traffic").get("down").asText() + "\""),
                    "the page draws the JSON's chart");

            final JsonNode carol = getJson("/devices/carol");
            assertEquals(virtualIp, carol.get("device").get("virtualIp").asText());
            assertEquals("ESTABLISHED", carol.get("sas").get(0).get("state").asText());
            assertEquals(288, carol.get("chart").get("points").asInt());
            assertTrue(getPage("/devices/carol").body().contains(carol.get("connections").get("summary").asText()));
            phone.disconnect();
        }
        assertEquals(5, getJson("/devices").get("devices").size());
        assertEquals(200, get("/devices/" + URLEncoder.encode("bob@example.com", StandardCharsets.UTF_8)).statusCode());
        final HttpResponse<String> missing = get("/devices/mallory");
        assertEquals(404, missing.statusCode());
        assertTrue(missing.body().contains("No client 'mallory'"));
        final JsonNode events = getJson("/activity").get("events");
        assertEquals("disconnected", events.get(0).get("what").asText(), "newest first");
        assertTrue(getJson("/diagnostics").get("counters").size() > 0);
    }

    /**
     * The pages' script is a static file, loaded by build so a new one isn't served from cache.
     */
    @Test
    public void servesItsScriptAsAStaticFile() throws Exception {
        final HttpResponse<String> script = getPage("/static/espresso.js");
        assertEquals(200, script.statusCode());
        assertTrue(script.headers().firstValue(HttpHeaders.CONTENT_TYPE).orElse("").contains("javascript"));
        assertEquals("public,max-age=3600", script.headers().firstValue(HttpHeaders.CACHE_CONTROL).orElse(""));
        assertTrue(script.body().contains("refreshPage"));
        final String page = getPage("/").body();
        assertTrue(page.contains("<script src=\"/espresso/static/espresso.js?v="
                + BuildVersion.getInstance().getBuildNumber() + "\" defer>"), "loaded by build");
        assertTrue(page.contains("<body data-refresh=\"10000\">"));
        assertTrue(page.contains("<noscript><meta http-equiv=\"refresh\" content=\"10\"></noscript>"));
        // No directory listings, no missing files, and nothing from outside static/.
        final HttpResponse<String> directory = getPage("/static/");
        assertTrue(directory.statusCode() >= 400, "directory: " + directory.statusCode());
        assertTrue(!directory.body().contains("espresso.js"), "no listing");
        assertEquals(404, getPage("/static/foobar.js").statusCode());
        final HttpResponse<String> outside = getPage("/static/%2e%2e/templates/layout.ftl");
        assertTrue(outside.statusCode() >= 400, "outside: " + outside.statusCode());
        assertTrue(!outside.body().contains("<#macro"));
    }

    private void assertPage(
            final String path,
            final String name) throws Exception {
        final HttpResponse<String> page = getPage(path);
        assertEquals(200, page.statusCode(), path);
        assertTrue(page.body().contains("class=\"active\">" + name + "</a>"), path);
        assertEquals(1, count(page.body(), "class=\"active\""), path);
        assertTrue(page.body().contains("<a href=\"/espresso/diagnostics\""), path);
    }

    private static int count(
            final String haystack,
            final String needle) {
        int count = 0;
        for (int i = haystack.indexOf(needle); i >= 0; i = haystack.indexOf(needle, i + 1)) {
            count++;
        }
        return count;
    }

}
