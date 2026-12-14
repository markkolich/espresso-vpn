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

package espresso.engine.ike.sa;

import java.util.BitSet;

/**
 * The ESP anti-replay window (RFC 4303 3.4.3): accepts each sequence number at most once, and
 * none older than {@link #SIZE} behind the highest seen. Bits are kept in a ring indexed by
 * {@code sequence % SIZE}.
 *
 * <p>{@link #check} before decrypting, {@link #accept} only after the packet authenticates, so a
 * forged packet cannot move the window.
 */
public final class ReplayWindow {

    public static final int SIZE = 1024;

    private final BitSet seen_;
    private long highest_;

    public ReplayWindow() {
        seen_ = new BitSet(SIZE);
    }

    /**
     * Whether {@code sequence} (an unsigned 32-bit value) would be accepted.
     */
    public boolean check(
            final long sequence) {
        if (sequence == 0L) {
            return false;
        }

        if (sequence > highest_) {
            return true;
        }

        final long behind = highest_ - sequence;
        return behind < SIZE && !seen_.get(index(sequence));
    }

    /**
     * Whether {@code sequence} is newer than any accepted so far, rather than a late (reordered or
     * replayed) one that still fits in the window.
     */
    public boolean isNewest(
            final long sequence) {
        return sequence > highest_;
    }

    /**
     * Records {@code sequence} as received. Call only after {@link #check} and authentication.
     */
    public void accept(
            final long sequence) {
        if (sequence > highest_) {
            final long advance = sequence - highest_;
            if (advance >= SIZE) {
                seen_.clear();
            } else {
                for (long s = highest_ + 1; s <= sequence; s++) {
                    seen_.clear(index(s));
                }
            }

            highest_ = sequence;
        }

        seen_.set(index(sequence));
    }

    private static int index(
            final long sequence) {
        return (int) (sequence % SIZE);
    }

}
