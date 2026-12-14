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

package espresso.entities.api.response;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

public final class MobileConfigEntityTest {

    @Test
    public void savesAsTheDeviceNameTest() {
        assertEquals("attachment; filename=\"foo-bar_1.mobileconfig\"",
                MobileConfigEntity.contentDisposition("foo-bar_1"));
    }

    @Test
    public void replacesAnythingElseWithUnderscoresTest() {
        assertEquals("attachment; filename=\"foo_example_com.mobileconfig\"",
                MobileConfigEntity.contentDisposition("foo@example.com"));
        // Quotes can't break out of the quoted file name.
        assertEquals("attachment; filename=\"foo_bar_.mobileconfig\"",
                MobileConfigEntity.contentDisposition("foo \"bar\""));
    }

}
