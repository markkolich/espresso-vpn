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

import curacao.entities.CuracaoEntity;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;

import static curacao.core.servlet.HttpStatus.SC_OK;

/**
 * A {@code .mobileconfig} profile, served with the media type iOS and macOS recognize as a
 * configuration profile.
 */
public final class MobileConfigEntity implements CuracaoEntity {

    private static final String CONTENT_TYPE = "application/x-apple-aspen-config; charset=utf-8";
    private static final String EXTENSION = ".mobileconfig";

    /**
     * What a file name keeps, as in Curacao's {@code ContentDisposition}; runs of anything else
     * become one '_'.
     */
    private static final String UNSAFE_FILE_NAME_CHARACTERS = "[^a-zA-Z0-9-_]+";

    private final byte[] body_;

    public MobileConfigEntity(
            final String xml) {
        body_ = xml.getBytes(StandardCharsets.UTF_8);
    }

    /**
     * The Content-Disposition that saves a profile as {@code <id>.mobileconfig}, e.g.
     * {@code attachment; filename="iphone.mobileconfig"}.
     */
    public static String contentDisposition(
            final String id) {
        return "attachment; filename=\"" + id.replaceAll(UNSAFE_FILE_NAME_CHARACTERS, "_") + EXTENSION + "\"";
    }

    @Override
    public int getStatus() {
        return SC_OK;
    }

    @Override
    public String getContentType() {
        return CONTENT_TYPE;
    }

    @Override
    public void write(
            final OutputStream os) throws Exception {
        os.write(body_);
    }

}
