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

package espresso.engine.ike.payload;

import com.google.common.collect.ImmutableMap;
import espresso.engine.ike.IkeMessage;
import espresso.engine.ike.IkeParseException;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Map;
import java.util.Random;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * Every parser of peer bytes, fed short random bodies: anything but {@link IkeParseException}
 * escaping is a bug, which {@code IkeResponder.onMessage} logs with a stack trace. A 1 to 3 byte
 * TS or CP payload threw IllegalArgumentException, from anyone who had done IKE_SA_INIT.
 */
public final class PayloadFuzzTest {

    private static final long SEED = 0x5EED_E5BE_55L;
    private static final int MAX_LENGTH = 64;
    private static final int ROUNDS_PER_LENGTH = 2_000;

    private static final Map<String, Consumer<byte[]>> PARSERS = ImmutableMap.<String, Consumer<byte[]>>builder()
            .put("AUTH", AuthPayload::parse)
            .put("CP", CpPayload::parse)
            .put("Delete", DeletePayload::parse)
            .put("ID", IdPayload::parse)
            .put("KE", KePayload::parse)
            .put("Notify", NotifyPayload::parse)
            .put("SA", SaPayload::parse)
            .put("TS", TsPayload::parse)
            .put("message", IkeMessage::parse)
            .build();

    @Test
    public void shortTsAndCpPayloadsAreParseErrorsTest() {
        for (int length = 0; length < 4; length++) {
            final byte[] body = new byte[length];
            assertThrows(IkeParseException.class, () -> TsPayload.parse(body));
            assertThrows(IkeParseException.class, () -> CpPayload.parse(body));
        }
    }

    @Test
    public void onlyParseErrorsEscapeTest() {
        final Random random = new Random(SEED);
        PARSERS.forEach((name, parser) -> {
            for (int length = 0; length <= MAX_LENGTH; length++) {
                parse(name, parser, new byte[length]);
                final byte[] ones = new byte[length];
                Arrays.fill(ones, (byte) 0xFF);
                parse(name, parser, ones);
                for (int round = 0; round < ROUNDS_PER_LENGTH; round++) {
                    final byte[] body = new byte[length];
                    random.nextBytes(body);
                    parse(name, parser, body);
                }
            }
        });
    }

    private static void parse(
            final String name,
            final Consumer<byte[]> parser,
            final byte[] body) {
        try {
            parser.accept(body);
        } catch (final IkeParseException e) {
            // Expected of nearly every input.
        } catch (final RuntimeException e) {
            fail(name + " parser threw " + e + " for " + Arrays.toString(body), e);
        }
    }

}
