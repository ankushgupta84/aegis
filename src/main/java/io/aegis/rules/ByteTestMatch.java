package io.aegis.rules;

import io.aegis.http.RuleBuffer;
import java.util.List;

/**
 * A {@code byte_test} placed on a buffer: the buffer of the match before it when relative, else
 * the sticky buffer. It reads the previous match's end but never moves it.
 */
public record ByteTestMatch(RuleBuffer buffer, List<Transform> transforms, ByteTest test) implements Condition {

    public ByteTestMatch {
        transforms = List.copyOf(transforms);
    }

    /** False: a negated operator is part of the test, and a failed read never matches. */
    @Override
    public boolean negated() {
        return false;
    }
}
