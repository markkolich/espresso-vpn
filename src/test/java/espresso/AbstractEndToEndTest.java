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
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.common.collect.ImmutableMap;
import com.google.common.net.HostAndPort;
import com.google.common.net.HttpHeaders;
import com.typesafe.config.ConfigFactory;
import espresso.engine.net.Ipv4;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.TestInstance;

import javax.annotation.Nullable;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Boots the whole stack exactly as {@link Application} does (Jetty, Curacao, and the VPN
 * server) on ephemeral ports, using the given config resource, once per test class.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS) // One server for all tests in a class.
public abstract class AbstractEndToEndTest {

    /**
     * The tunnel gateway: the first host address of the test pool.
     */
    protected static final int GATEWAY = Ipv4.parse("10.77.0.1");

    protected static final ObjectMapper MAPPER = new ObjectMapper();
    protected static final HttpClient HTTP = HttpClient.newHttpClient();

    /**
     * The {@code Authorization} header that logs in as the test configuration's user.
     */
    protected static final String AUTHORIZATION = basic("foobar", "foobar-test-password");

    private final String configResource_;

    private Server server_;
    private Map<String, String> systemProperties_;

    protected String apiBaseUri_;
    protected InetSocketAddress ikeAddress_;
    protected InetSocketAddress natTraversalAddress_;

    protected AbstractEndToEndTest(
            final String configResource) {
        configResource_ = configResource;
    }

    /**
     * Config overrides, as system properties (which take precedence over the config file), for
     * values only known at runtime such as a test server's port. Called before the stack boots.
     */
    protected Map<String, String> systemProperties() throws Exception {
        return ImmutableMap.of();
    }

    @BeforeAll
    public final void startServer() throws Exception {
        systemProperties_ = systemProperties();
        systemProperties_.forEach(System::setProperty);
        // Curacao loads its config (and ours) through ConfigFactory.load() at context startup.
        System.setProperty("config.resource", configResource_);
        ConfigFactory.invalidateCaches();

        server_ = Application.buildServer("127.0.0.1", 0);
        server_.start();

        final int httpPort = ((ServerConnector) server_.getConnectors()[0]).getLocalPort();
        apiBaseUri_ = "http://127.0.0.1:" + httpPort + "/espresso/api/v1";

        // The IKE listeners were bound to port 0 too; ask the status API where they ended up.
        final JsonNode ike = getJson("/status").path("ike");
        ikeAddress_ = toAddress(text(ike, "listenAddress"));
        natTraversalAddress_ = toAddress(text(ike, "natTraversalListenAddress"));
    }

    @AfterAll
    public final void stopServer() throws Exception {
        if (server_ != null) {
            server_.stop();
        }

        System.clearProperty("config.resource");
        if (systemProperties_ != null) {
            systemProperties_.keySet().forEach(System::clearProperty);
        }

        ConfigFactory.invalidateCaches();
    }

    /**
     * GETs a path relative to the application's root, e.g. {@code "/"} for the status page.
     */
    protected HttpResponse<String> getPage(
            final String path) throws Exception {
        final String root = apiBaseUri_.substring(0, apiBaseUri_.length() - "/api/v1".length());
        final HttpRequest request = loggedIn(root + path)
                .build();

        return HTTP.send(request, HttpResponse.BodyHandlers.ofString());
    }

    protected HttpResponse<String> get(
            final String path) throws Exception {
        final HttpRequest request = loggedIn(apiBaseUri_ + path)
                .build();
        return HTTP.send(request, HttpResponse.BodyHandlers.ofString());
    }

    /**
     * A request to {@code uri} that logs in as the test configuration's user.
     */
    protected static HttpRequest.Builder loggedIn(
            final String uri) {
        return HttpRequest.newBuilder(URI.create(uri))
                .header(HttpHeaders.AUTHORIZATION, AUTHORIZATION);
    }

    /**
     * An HTTP Basic {@code Authorization} header's value.
     */
    protected static String basic(
            final String username,
            final String password) {
        final byte[] credentials = (username + ":" + password).getBytes(StandardCharsets.UTF_8);
        return "Basic " + Base64.getEncoder().encodeToString(credentials);
    }

    protected JsonNode getJson(
            final String path) throws Exception {
        final HttpResponse<String> response = get(path);
        assertEquals(200, response.statusCode(), response.body());

        return MAPPER.readTree(response.body());
    }

    // Tunnel helpers

    protected static byte[] ping(
            final TestIkeInitiator phone,
            final int sequence) throws IOException {
        phone.sendPacket(echoRequest(phone, sequence));
        return phone.receivePacket();
    }

    /**
     * The text of {@code node}'s {@code field}, or "" if it has none.
     */
    protected static String text(
            final JsonNode node,
            final String field) {
        final JsonNode value = node.path(field);
        return value.asText();
    }

    /**
     * An ICMP echo request from the phone's virtual IP to the gateway.
     */
    protected static byte[] echoRequest(
            final TestIkeInitiator phone,
            final int sequence) {
        final byte[] icmp = ByteBuffer.allocate(16)
                .put((byte) 8)
                .put((byte) 0)
                .putShort((short) 0)
                .putShort((short) 0x1234)
                .putShort((short) sequence)
                .putLong(0x0102030405060708L)
                .array();
        final int checksum = Ipv4.checksum(icmp, 0, icmp.length, 0);
        icmp[2] = (byte) (checksum >>> 8);
        icmp[3] = (byte) checksum;

        return Ipv4.build(Ipv4.PROTOCOL_ICMP, phone.getVirtualIp(), GATEWAY, sequence, icmp);
    }

    protected JsonNode findSa(
            final String identity) throws Exception {
        final JsonNode sa = findSaOrNull(identity);
        assertTrue(sa != null, "no SA for " + identity);

        return sa;
    }

    @Nullable
    protected JsonNode findSaOrNull(
            final String identity) throws Exception {
        for (final JsonNode sa : getJson("/sas").path("sas")) {
            if (identity.equals(text(sa, "identity"))) {
                return sa;
            }
        }

        return null;
    }

    /**
     * Parses {@link InetSocketAddress#toString()}, which is "hostname/literal:port" (the
     * hostname part may be empty).
     */
    private static InetSocketAddress toAddress(
            final String address) {
        final HostAndPort hostAndPort = HostAndPort.fromString(address.substring(address.indexOf('/') + 1));
        return new InetSocketAddress(hostAndPort.getHost(), hostAndPort.getPort());
    }

}
