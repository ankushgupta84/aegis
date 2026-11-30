package io.aegis.regex;

import java.util.List;

/** A parsed regular expression, reduced to the forms a finite automaton needs. */
sealed interface RegexNode {

    /** Matches the empty string. */
    record Empty() implements RegexNode {
    }

    /** Matches one byte in the set. */
    record Bytes(ByteSet set) implements RegexNode {
    }

    record Concat(List<RegexNode> parts) implements RegexNode {
    }

    record Alternation(List<RegexNode> options) implements RegexNode {
    }

    /**
     * Matches {@code node} between {@code min} and {@code max} times; {@code max} is
     * {@link #UNBOUNDED} for no limit. Greediness is not recorded: whether some match exists does
     * not depend on it.
     */
    record Repeat(RegexNode node, int min, int max) implements RegexNode {
        static final int UNBOUNDED = -1;
    }

    /** A zero-width condition on the text around the current position. */
    record Assertion(Kind kind) implements RegexNode {
    }

    enum Kind {
        /** Start of the text: {@code \A}, or {@code ^} without the multiline flag. */
        BEGIN_TEXT,
        /** Start of the text or just after a newline: {@code ^} with the multiline flag. */
        BEGIN_LINE,
        /** End of the text: {@code \z}, or {@code $} without the multiline flag. */
        END_TEXT,
        /** End of the text or just before a newline: {@code $} with the multiline flag. */
        END_LINE,
        /** {@code \b}: exactly one of the bytes either side is an ASCII word byte. */
        WORD_BOUNDARY,
        /** {@code \B}. */
        NOT_WORD_BOUNDARY
    }
}
