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
import com.google.common.collect.Multimap;
import com.google.common.net.HttpHeaders;
import curacao.entities.CuracaoEntity;
import org.apache.commons.codec.binary.StringUtils;

import javax.annotation.Nonnull;
import java.io.OutputStream;

/**
 * A {@code .mobileconfig} profile, served with the media type iOS and macOS recognize as a
 * configuration profile, and a Content-Disposition that saves it as {@code <id>.mobileconfig}, not
 * as the URL's last segment ("mobileconfig").
 */
public final class MobileConfigEntity implements CuracaoEntity {

    private static final String CONTENT_TYPE = "application/x-apple-aspen-config; charset=utf-8";
    private static final String EXTENSION = ".mobileconfig";

    /**
     * What a file name keeps, as in Curacao's {@code ContentDisposition}; runs of anything else
     * become one '_'.
     */
    private static final String UNSAFE_FILE_NAME_CHARACTERS = "[^a-zA-Z0-9-_]+";

    private final String id_;
    private final String xml_;

    /**
     * The profile of the device with the given id, as XML.
     */
    public MobileConfigEntity(
            final String id,
            final String xml) {
        id_ = id;
        xml_ = xml;
    }

    @Nonnull
    @Override
    public String getContentType() {
        return CONTENT_TYPE;
    }

    /**
     * The Content-Disposition that saves the profile as {@code <id>.mobileconfig}, e.g.
     * {@code attachment; filename="iphone.mobileconfig"}.
     */
    @Nonnull
    @Override
    public Multimap<String, String> getHeaders() {
        final String fileName = id_.replaceAll(UNSAFE_FILE_NAME_CHARACTERS, "_") + EXTENSION;
        return ImmutableListMultimap.of(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + fileName + "\"");
    }

    @Override
    public void write(
            final OutputStream os) throws Exception {
        os.write(StringUtils.getBytesUtf8(xml_));
    }

}
