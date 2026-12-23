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

package espresso.engine.net;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

public final class SendSequenceTest {

    private static final int ISS = 1_000;

    @Test
    public void startsWithTheSynAckOutTest() {
        final SendSequence seq = new SendSequence(ISS);
        assertEquals(ISS, seq.una());
        assertEquals(ISS + 1, seq.nxt());
        assertEquals(ISS + 1, seq.highestSent());

        seq.acknowledgeSyn(ISS + 1);
        assertFalse(seq.hasInFlight());
        assertEquals(0, seq.inFlight());
    }

    /**
     * A rewind sends again from the oldest unacknowledged byte, but the highest sent stays: the
     * client may acknowledge everything it held past the hole at once.
     */
    @Test
    public void rewindsKeepTheHighestSentTest() {
        final SendSequence seq = established();
        seq.sentTo(ISS + 1 + 3_000);
        seq.rewind();
        assertEquals(ISS + 1, seq.nxt());
        assertEquals(ISS + 1 + 3_000, seq.highestSent());
        assertTrue(seq.isRetransmission(ISS + 1 + 1_000));
        assertFalse(seq.isRetransmission(ISS + 1 + 3_000));

        assertEquals(3_000, seq.acknowledge(ISS + 1 + 3_000), "past the rewound nxt");
        assertEquals(ISS + 1 + 3_000, seq.nxt(), "carried on from the ACK");
        assertFalse(seq.hasInFlight());
    }

    @Test
    public void theFinTakesASequenceNumberButNoByteTest() {
        final SendSequence seq = established();
        seq.sentTo(ISS + 1 + 100);
        seq.finSent();
        assertTrue(seq.isFinSent());
        assertEquals(ISS + 1 + 100, seq.finSeq());
        assertEquals(ISS + 1 + 101, seq.highestSent());

        seq.rewind();
        assertFalse(seq.isFinSent(), "sent again after the data");
        assertEquals(ISS + 1 + 101, seq.highestSent(), "the FIN still counts as sent");

        assertEquals(100, seq.acknowledge(ISS + 1 + 101));
        assertTrue(seq.isFinAcked());
        assertTrue(seq.isFinSent());
    }

    @Test
    public void wrapsAroundModuloTwoToTheThirtyTwoTest() {
        final SendSequence seq = new SendSequence(Integer.MAX_VALUE - 10);
        seq.acknowledgeSyn(Integer.MAX_VALUE - 9);
        seq.sentTo(Integer.MAX_VALUE - 9 + 100);
        assertEquals(100, seq.inFlight());
        assertTrue(seq.isRetransmission(Integer.MAX_VALUE));
        assertEquals(50, seq.acknowledge(Integer.MAX_VALUE - 9 + 50));
        assertEquals(50, seq.inFlight());
    }

    private static SendSequence established() {
        final SendSequence seq = new SendSequence(ISS);
        seq.acknowledgeSyn(ISS + 1);

        return seq;
    }

}
