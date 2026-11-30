package io.aegis.regex;

import java.util.Arrays;

/**
 * A set of byte values 0–255. Aegis inspects text that holds one byte per char, so a regex over
 * such text needs no larger alphabet. Mutable while a parser builds it; treat it as fixed once it
 * is part of a {@link RegexNode}.
 */
final class ByteSet {

    private final long[] words = new long[4];

    static ByteSet of(int... bytes) {
        ByteSet set = new ByteSet();
        for (int b : bytes) {
            set.add(b);
        }
        return set;
    }

    static ByteSet range(int from, int to) {
        ByteSet set = new ByteSet();
        set.addRange(from, to);
        return set;
    }

    void add(int b) {
        words[b >>> 6] |= 1L << b;
    }

    void addRange(int from, int to) {
        for (int b = Math.max(0, from); b <= Math.min(255, to); b++) {
            add(b);
        }
    }

    void addAll(ByteSet other) {
        for (int i = 0; i < 4; i++) {
            words[i] |= other.words[i];
        }
    }

    boolean contains(int b) {
        return b >= 0 && b < 256 && (words[b >>> 6] & (1L << b)) != 0;
    }

    ByteSet complement() {
        ByteSet result = new ByteSet();
        for (int i = 0; i < 4; i++) {
            result.words[i] = ~words[i];
        }
        return result;
    }

    boolean isEmpty() {
        return (words[0] | words[1] | words[2] | words[3]) == 0;
    }

    ByteSet copy() {
        ByteSet result = new ByteSet();
        result.addAll(this);
        return result;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof ByteSet set && Arrays.equals(words, set.words);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(words);
    }
}
