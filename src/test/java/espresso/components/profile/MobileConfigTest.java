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

package espresso.components.profile;

import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class MobileConfigTest {

    @Test
    public void onDemandConnectsAlwaysTest() throws Exception {
        final Element ikev2 = ikev2(profile(true, "High"));
        assertEquals("1", value(ikev2, "OnDemandEnabled").orElseThrow().getTextContent());
        assertEquals("High", value(ikev2, "DeadPeerDetectionRate").orElseThrow().getTextContent());
        final Element rules = (Element) value(ikev2, "OnDemandRules").orElseThrow();
        assertEquals("array", rules.getTagName());
        final NodeList rule = rules.getElementsByTagName("dict");

        assertEquals(1, rule.getLength());
        assertEquals("Connect", value((Element) rule.item(0), "Action").orElseThrow().getTextContent());
    }

    @Test
    public void withoutOnDemandThereAreNoRulesTest() throws Exception {
        final Element ikev2 = ikev2(profile(false, "Medium"));
        assertEquals("0", value(ikev2, "OnDemandEnabled").orElseThrow().getTextContent());
        assertFalse(value(ikev2, "OnDemandRules").isPresent());
        assertEquals("Medium", value(ikev2, "DeadPeerDetectionRate").orElseThrow().getTextContent());
        assertEquals("0", value(ikev2, "IncludeAllNetworks").orElseThrow().getTextContent());
        assertFalse(value(ikev2, "ExcludeLocalNetworks").isPresent());
    }

    @Test
    public void killSwitchIncludesAllNetworksTest() throws Exception {
        final Element lenient = ikev2(killSwitch(true));
        assertEquals("1", value(lenient, "IncludeAllNetworks").orElseThrow().getTextContent());
        assertEquals("1", value(lenient, "ExcludeLocalNetworks").orElseThrow().getTextContent());
        // Stricter: the local network goes through the tunnel too.
        final Element strict = ikev2(killSwitch(false));
        assertEquals("1", value(strict, "IncludeAllNetworks").orElseThrow().getTextContent());
        assertEquals("0", value(strict, "ExcludeLocalNetworks").orElseThrow().getTextContent());
        // On demand and the kill switch together.
        assertEquals("1", value(strict, "OnDemandEnabled").orElseThrow().getTextContent());
    }

    @Test
    public void cellularFallbackIsLeftOutUnlessOnTest() throws Exception {
        final Element on = ikev2(new MobileConfig("Espresso VPN", "vpn.example.com", "vpn.example.com", "foobar",
                "secret", "ChaCha20Poly1305", true, "Medium", false, true, true, new byte[32], true).toXml());
        final Node fallback = value(on, "EnableFallback").orElseThrow();
        assertEquals("integer", ((Element) fallback).getTagName());
        assertEquals("1", fallback.getTextContent());
        assertTrue(value(on, "PPK").isPresent(), "what follows it is still there");
        assertFalse(value(ikev2(profile(true, "Medium")), "EnableFallback").isPresent());
    }

    @Test
    public void carriesThePostQuantumKeyTest() throws Exception {
        final byte[] ppk = new byte[32];
        for (int i = 0; i < ppk.length; i++) {
            ppk[i] = (byte) i;
        }

        final Element ikev2 = ikev2(new MobileConfig("Espresso VPN", "vpn.example.com", "vpn.example.com", "foobar",
                "secret", "ChaCha20Poly1305", false, "Medium", false, true, false, ppk, true).toXml());
        final Node data = value(ikev2, "PPK").orElseThrow();
        assertEquals("data", ((Element) data).getTagName());
        final String encoded = data.getTextContent().trim();
        assertArrayEquals(ppk, Base64.getDecoder().decode(encoded));
        assertEquals("foobar", value(ikev2, "PPKIdentifier").orElseThrow().getTextContent());
        assertEquals("1", value(ikev2, "PPKMandatory").orElseThrow().getTextContent());
        // And none of it for a device without one.
        assertFalse(value(ikev2(profile(false, "Medium")), "PPK").isPresent());
        assertFalse(value(ikev2(profile(false, "Medium")), "PPKIdentifier").isPresent());
    }

    @Test
    public void escapesValuesTest() throws Exception {
        final String xml = new MobileConfig("Foo & <Bar>", "vpn.example.com", "vpn.example.com", "foobar",
                "secret", "ChaCha20Poly1305", false, "Low", false, true, false, null, false).toXml();
        assertTrue(xml.contains("Foo &amp; &lt;Bar&gt;"));
        assertEquals("Foo & <Bar>", value(top(xml), "PayloadDisplayName").orElseThrow().getTextContent());
    }

    private static String profile(
            final boolean onDemand,
            final String deadPeerDetection) {
        return new MobileConfig("Espresso VPN", "vpn.example.com", "vpn.example.com", "foobar", "secret",
                "ChaCha20Poly1305", onDemand, deadPeerDetection, false, true, false, null, false).toXml();
    }

    private static String killSwitch(
            final boolean allowLan) {
        return new MobileConfig("Espresso VPN", "vpn.example.com", "vpn.example.com", "foobar", "secret",
                "ChaCha20Poly1305", true, "High", true, allowLan, false, null, false).toXml();
    }

    private static Document parse(
            final String xml) throws Exception {
        final DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        // Well formed is all that matters here; don't fetch Apple's DTD.
        factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
        factory.setIgnoringElementContentWhitespace(true);

        return factory.newDocumentBuilder().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
    }

    /**
     * The profile's top level dictionary.
     */
    private static Element top(
            final String xml) throws Exception {
        return (Element) parse(xml).getDocumentElement().getElementsByTagName("dict").item(0);
    }

    /**
     * The IKEv2 dictionary of the profile's one VPN payload.
     */
    private static Element ikev2(
            final String xml) throws Exception {
        final Element payload = (Element) ((Element) value(top(xml), "PayloadContent").orElseThrow())
                .getElementsByTagName("dict")
                .item(0);
        return (Element) value(payload, "IKEv2").orElseThrow();
    }

    /**
     * The value after {@code <key>name</key>} among a plist dict's direct children.
     */
    private static Optional<Node> value(
            final Element dict,
            final String name) {
        for (Node child = dict.getFirstChild(); child != null; child = child.getNextSibling()) {
            if (child instanceof Element key && "key".equals(key.getTagName()) && name.equals(key.getTextContent())) {
                Node next = key.getNextSibling();
                while (next != null && !(next instanceof Element)) {
                    next = next.getNextSibling();
                }

                return Optional.ofNullable(next);
            }
        }

        return Optional.empty();
    }

}
