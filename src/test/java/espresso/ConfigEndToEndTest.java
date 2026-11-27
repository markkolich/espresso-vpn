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
import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import org.junit.jupiter.api.Test;

import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * How the server is configured, at {@code api/v1/config} and at the top of the status page:
 * each setting with where its value came from, and never a key.
 */
public final class ConfigEndToEndTest extends AbstractEndToEndTest {

    public ConfigEndToEndTest() {
        super("espresso-test.conf");
    }

    @Override
    protected Map<String, String> systemProperties() {
        return ImmutableMap.of("espresso.profile.on-demand", "true");
    }

    @Test
    public void listsSettingsWithWhereTheyCameFrom() throws Exception {
        final HttpResponse<String> response = get("/config");
        assertEquals(200, response.statusCode());
        assertFalse(response.body().contains("test-key"), "keys are never shown");

        final JsonNode sections = MAPPER.readTree(response.body()).path("sections");
        final ImmutableList.Builder<String> names = ImmutableList.builder();
        sections.forEach(section -> names.add(section.path("name").asText()));
        assertEquals(ImmutableList.of("Profiles", "Tunnel", "IKE", "Limits and timeouts"), names.build());

        assertSetting(sections, "espresso.ike.server-id", "vpn.example.com", "espresso-test.conf");
        assertSetting(sections, "espresso.profile.encryption", "ChaCha20Poly1305", "default");
        assertSetting(sections, "espresso.profile.on-demand", "on", "system properties");
        assertSetting(sections, "espresso.profile.dead-peer-detection", "Medium (every 10 minutes)", "default");
        assertSetting(sections, "espresso.network.routes", "full tunnel (0.0.0.0/0)", "default");
        assertSetting(sections, "espresso.network.admin.enabled", "on: http://10.77.0.1/espresso/", "default");
        assertSetting(sections, "espresso.ike.idle-timeout", "30m", "default");
        assertSetting(sections, "espresso.clients", "5 configured", "espresso-test.conf");
    }

    @Test
    public void showsThemOnTheConfigurationPage() throws Exception {
        final String page = getPage("/config").body();
        assertTrue(page.contains("<h1>Configuration</h1>"));
        assertTrue(page.contains("class=\"active\">Configuration</a>"), "selected in the navigation");
        assertTrue(page.contains("espresso.profile.kill-switch"));
        assertTrue(page.contains("<span class=\"pill src\">espresso-test.conf</span>"));
        assertFalse(page.contains("test-key"));
    }

    private static void assertSetting(
            final JsonNode sections,
            final String key,
            final String value,
            final String source) {
        final List<JsonNode> found = ImmutableList.copyOf(sections.findValues("settings")).stream()
                .flatMap(settings -> ImmutableList.copyOf(settings).stream())
                .filter(setting -> key.equals(setting.path("key").asText()))
                .collect(ImmutableList.toImmutableList());
        assertEquals(1, found.size(), key);
        assertEquals(value, found.get(0).path("value").asText(), key);
        assertEquals(source, found.get(0).path("source").asText(), key);
    }

}
