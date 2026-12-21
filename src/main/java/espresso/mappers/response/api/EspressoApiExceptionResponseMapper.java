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

package espresso.mappers.response.api;

import curacao.annotations.Injectable;
import curacao.annotations.Mapper;
import curacao.jackson.mappers.AbstractJacksonExceptionMapper;
import espresso.components.EspressoJacksonObjectMapper;
import espresso.entities.api.response.v1.StatusResponse;
import espresso.exceptions.api.EspressoApiException;
import org.apache.commons.lang3.StringUtils;

import javax.annotation.Nonnull;

/**
 * Answers an {@link EspressoApiException} with its status and a JSON error: {"error": "..."}.
 */
@Mapper
public final class EspressoApiExceptionResponseMapper extends AbstractJacksonExceptionMapper<EspressoApiException> {

    @Injectable
    public EspressoApiExceptionResponseMapper(
            final EspressoJacksonObjectMapper espressoJacksonObjectMapper) {
        super(espressoJacksonObjectMapper.getObjectMapper());
    }

    @Nonnull
    @Override
    protected StatusResponse.Error toError(
            @Nonnull final EspressoApiException exception) {
        final String message = StringUtils.defaultString(exception.getMessage());
        return new StatusResponse.Error(message);
    }

}
