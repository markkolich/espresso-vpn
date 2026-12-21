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

package espresso.entities.api.response;

import com.google.common.collect.ImmutableListMultimap;
import com.google.common.net.HttpHeaders;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

public final class MobileConfigEntityTest {

    @Test
    public void savesAsTheDeviceNameTest() {
        assertEquals(contentDisposition("attachment; filename=\"foo-bar_1.mobileconfig\""),
                new MobileConfigEntity("foo-bar_1", "<plist/>").getHeaders());
    }

    @Test
    public void replacesAnythingElseWithUnderscoresTest() {
        assertEquals(contentDisposition("attachment; filename=\"foo_example_com.mobileconfig\""),
                new MobileConfigEntity("foo@example.com", "<plist/>").getHeaders());
        // Quotes can't break out of the quoted file name.
        assertEquals(contentDisposition("attachment; filename=\"foo_bar_.mobileconfig\""),
                new MobileConfigEntity("foo \"bar\"", "<plist/>").getHeaders());
    }

    private static ImmutableListMultimap<String, String> contentDisposition(
            final String value) {
        return ImmutableListMultimap.of(HttpHeaders.CONTENT_DISPOSITION, value);
    }

}
