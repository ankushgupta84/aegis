package io.aegis.rules;

import io.aegis.http.RuleBuffer;
import java.util.List;

/**
 * Suricata's {@code isdataat}: whether the buffer holds data at a position.
 *
 * <p>Suricata 7 measures the two forms differently, and so does this: an absolute
 * {@code isdataat:N} holds when {@code N < length} (a byte exists at index N), a relative one
 * holds when {@code end + N <= length} (N bytes follow the previous match). Negation flips either.
 * The test reads the previous match's end but never moves it.
 *
 * @param position N, at most 65,535
 * @param relative true for {@code ,relative}: count from the end of the previous match
 */
public record DataAtMatch(RuleBuffer buffer, List<Transform> transforms, int position, boolean relative,
        boolean negated) implements Condition {

    public DataAtMatch {
        transforms = List.copyOf(transforms);
    }

    /** True when the test holds for a buffer of {@code length} whose previous match ended at {@code end}. */
    public boolean holds(int length, int end) {
        boolean present = relative ? (long) end + position <= length : position < length;
        return present != negated;
    }
}
