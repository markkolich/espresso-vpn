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
import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.NotifyType;
import espresso.engine.ike.PayloadType;
import espresso.engine.net.Ipv4;
import org.junit.jupiter.api.Test;

import java.net.http.HttpResponse;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Post-quantum preshared keys (RFC 8784): the PPK is mixed into SK_d, SK_pi and SK_pr, so IKE_AUTH
 * and every Child SA (and rekey) depend on it. Pinging through the tunnel proves both ends mixed
 * it the same way; a required PPK can't be skipped or stripped.
 */
public final class PpkEndToEndTest extends AbstractEndToEndTest {

    private static final byte[] ALICE_PPK = Base64.getDecoder().decode("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=");
    private static final byte[] BOB_PPK = Base64.getDecoder().decode("QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=");
    private static final byte[] WRONG_PPK = new byte[32];

    public PpkEndToEndTest() {
        super("espresso-ppk-test.conf");
    }

    @Test
    public void mixesInThePpkThroughRekeysTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)
                .withPpk("alice", ALICE_PPK, false)) {
            final IkeMessage auth = phone.connect("alice", "alice-test-key-0123456789abcdef");
            assertTrue(auth.first(PayloadType.AUTH).isPresent(), "authenticated with the PPK mixed in");
            assertTrue(phone.wasPpkAgreed());
            assertTrue(phone.wasPpkUsed());
            // The Child SA's keys come from the mixed SK_d: a ping only works if both ends agree.
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 1)).source());
            assertTrue(findSa("alice").path("postQuantum").asBoolean());

            phone.rekeyChild();
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 2)).source());
            phone.rekeyIke();
            phone.rekeyChild();
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 3)).source());
            phone.disconnect();
        }

        final JsonNode connected = getJson("/events").path("events").findValues("detail").stream()
                .filter(detail -> detail.asText().contains("post-quantum PPK"))
                .findFirst()
                .orElse(null);
        assertTrue(connected != null, "the activity log says so");
    }

    @Test
    public void requiredPpkCannotBeSkippedOrWrongTest() throws Exception {
        // No USE_PPK at all.
        assertRejected(new TestIkeInitiator(ikeAddress_, natTraversalAddress_));
        // The wrong PPK, even offering to authenticate without one.
        assertRejected(new TestIkeInitiator(ikeAddress_, natTraversalAddress_).withPpk("alice", WRONG_PPK, true));
        // Someone else's PPK identifier.
        assertRejected(new TestIkeInitiator(ikeAddress_, natTraversalAddress_).withPpk("bob@example.com", BOB_PPK,
                true));
        // USE_PPK, then no PPK_IDENTITY (RFC 8784 3: AUTHENTICATION_FAILED).
        assertRejected(new TestIkeInitiator(ikeAddress_, natTraversalAddress_).withPpk(null, ALICE_PPK, false));
    }

    @Test
    public void anOptionalPpkMayFallBackTest() throws Exception {
        // Bob's PPK isn't required: the right one is used...
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)
                .withPpk("bob@example.com", BOB_PPK, true)) {
            phone.connect("bob@example.com", "bob-test-key-0123456789abcdef");
            assertTrue(phone.wasPpkUsed());
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 1)).source());
            phone.disconnect();
        }

        // ...one the server doesn't know falls back to NO_PPK_AUTH (RFC 8784 3)...
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)
                .withPpk("bob-old-ppk", WRONG_PPK, true)) {
            phone.connect("bob@example.com", "bob-test-key-0123456789abcdef");
            assertTrue(phone.wasPpkAgreed());
            assertFalse(phone.wasPpkUsed());
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 2)).source());
            assertFalse(findSa("bob@example.com").path("postQuantum").asBoolean());
            phone.disconnect();
        }

        // ...and a device without one still connects.
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)) {
            phone.connect("bob@example.com", "bob-test-key-0123456789abcdef");
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 3)).source());
            phone.disconnect();
        }

        // But naming bob's PPK with the wrong key fails, optional or not: the server has that PPK.
        assertRejected(new TestIkeInitiator(ikeAddress_, natTraversalAddress_).withPpk("bob@example.com", WRONG_PPK,
                true), "bob@example.com", "bob-test-key-0123456789abcdef");
    }

    @Test
    public void clientWithoutPpkFallsBackOnlyWithNoPpkAuthTest() throws Exception {
        try (TestIkeInitiator phone = new TestIkeInitiator(ikeAddress_, natTraversalAddress_)
                .withPpk("carol", WRONG_PPK, true)) {
            phone.connect("carol", "carol-test-key-0123456789abcdef");
            assertFalse(phone.wasPpkUsed());
            assertEquals(GATEWAY, Ipv4.parseHeader(ping(phone, 1)).source());
            phone.disconnect();
        }

        assertRejected(new TestIkeInitiator(ikeAddress_, natTraversalAddress_).withPpk("carol", WRONG_PPK, false),
                "carol", "carol-test-key-0123456789abcdef");
    }

    @Test
    public void profilesAndConfigurationShowItTest() throws Exception {
        final String alice = get("/clients/alice/mobileconfig").body();
        assertTrue(alice.contains("<key>PPK</key><data>AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=</data>"));
        assertTrue(alice.contains("<key>PPKIdentifier</key><string>alice</string>"));
        assertTrue(alice.contains("<key>PPKMandatory</key><integer>1</integer>"));
        assertTrue(get("/clients/bob@example.com/mobileconfig").body()
                .contains("<key>PPKMandatory</key><integer>0</integer>"));
        assertFalse(get("/clients/carol/mobileconfig").body().contains("<key>PPK</key>"));

        final HttpResponse<String> config = get("/config");
        assertTrue(config.body().contains("2 of 3 devices (1 required)"));
        assertFalse(config.body().contains("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"), "no keys");
    }

    private void assertRejected(
            final TestIkeInitiator phone) throws Exception {
        assertRejected(phone, "alice", "alice-test-key-0123456789abcdef");
    }

    private void assertRejected(
            final TestIkeInitiator phone,
            final String identity,
            final String psk) throws Exception {
        try (phone) {
            final IkeMessage response = phone.connect(identity, psk);
            assertTrue(response.findNotify(NotifyType.AUTHENTICATION_FAILED).isPresent(),
                    "expected AUTHENTICATION_FAILED, got " + response.payloads());
            assertTrue(response.first(PayloadType.AUTH).isEmpty());
        }
    }

}
