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

import com.google.common.net.HttpHeaders;
import org.junit.jupiter.api.Test;

import javax.annotation.Nullable;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Every page and API route asks for a username and password (HTTP Basic), and answers only one of
 * {@code espresso.api.users}.
 */
public final class LoginEndToEndTest extends AbstractEndToEndTest {

    public LoginEndToEndTest() {
        super("espresso-test.conf");
    }

    @Test
    public void asksAnyoneNotLoggedInForAUsernameAndPasswordTest() throws Exception {
        for (final String path : new String[] {"/api/v1/status", "/api/v1/overview", "/api/v1/psk",
                "/api/v1/clients/alice/mobileconfig", "/metrics", "/"}) {
            for (final String authorization : new String[] {null, basic("foobar", "wrong"),
                    basic("nobody", "foobar-test-password")}) {
                final HttpResponse<String> response = send(path, authorization);
                assertEquals(401, response.statusCode(), path);
                final Optional<String> challenge = response.headers().firstValue(HttpHeaders.WWW_AUTHENTICATE);
                assertEquals(Optional.of("Basic realm=\"Espresso\", charset=\"UTF-8\""), challenge, path);
                assertEquals("{\"error\":\"Unauthorized\"}", response.body(), path);
                assertFalse(response.body().contains("LocalIdentifier"), path);
            }
        }
    }

    @Test
    public void letsAUserInTest() throws Exception {
        for (final String path : new String[] {"/api/v1/status", "/api/v1/overview",
                "/api/v1/clients/alice/mobileconfig", "/metrics", "/"}) {
            final HttpResponse<String> response = send(path, AUTHORIZATION);
            assertEquals(200, response.statusCode(), path);
            assertTrue(response.headers().firstValue(HttpHeaders.WWW_AUTHENTICATE).isEmpty(), path);
        }
    }

    private HttpResponse<String> send(
            final String path,
            @Nullable final String authorization) throws Exception {
        final String root = apiBaseUri_.substring(0, apiBaseUri_.length() - "/api/v1".length());
        final HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(root + path));
        if (authorization != null) {
            request.header(HttpHeaders.AUTHORIZATION, authorization);
        }

        return HTTP.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

}
