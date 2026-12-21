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

package espresso.engine.metrics;

import com.google.common.collect.ImmutableMap;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

public final class PrometheusTextTest {

    @Test
    public void writesHelpTypeAndSamplesTest() {
        final String text = new PrometheusText()
                .counter("foo_total", "Foos seen.", 3)
                .metric("bar_bytes", "gauge", "Bars, per client.")
                .sample("bar_bytes", ImmutableMap.of("client", "a", "area", "heap"), 1.5)
                .toString();
        assertEquals("""
                # HELP foo_total Foos seen.
                # TYPE foo_total counter
                foo_total 3
                # HELP bar_bytes Bars, per client.
                # TYPE bar_bytes gauge
                bar_bytes{client="a",area="heap"} 1.5
                """, text);
    }

    @Test
    public void escapesLabelValuesTest() {
        assertEquals("a\\\\b\\\"c\\nd", PrometheusText.escapeLabel("a\\b\"c\nd"));
    }

    @Test
    public void formatsValuesTest() {
        assertEquals("0", PrometheusText.format(0));
        assertEquals("1234567890123", PrometheusText.format(1_234_567_890_123L));
        assertEquals("0.25", PrometheusText.format(0.25));
        assertEquals("NaN", PrometheusText.format(Double.NaN));
        assertEquals("+Inf", PrometheusText.format(Double.POSITIVE_INFINITY));
    }

}
