package io.aegis.waf;

import com.google.re2j.Pattern;
import io.aegis.regex.LazyDfa;
import io.aegis.rules.PcreMatch;
import java.util.Optional;

/**
 * A compiled {@code pcre} condition. RE2/J guarantees linear-time matching, so hostile input
 * cannot stall it. The DFA, when the regex is within its subset, answers whether there is a match
 * several times faster; RE2/J then runs only to find where a match ends.
 */
record PcreStep(int viewId, PcreMatch match, Pattern pattern, Optional<LazyDfa> dfa) implements Step {

    static PcreStep compile(int viewId, PcreMatch match) {
        int flags = (match.caseInsensitive() ? Pattern.CASE_INSENSITIVE : 0)
                | (match.dotAll() ? Pattern.DOTALL : 0)
                | (match.multiline() ? Pattern.MULTILINE : 0);
        return new PcreStep(viewId, match, Pattern.compile(match.regex(), flags),
                LazyDfa.compile(match.regex(), match.caseInsensitive(), match.dotAll(), match.multiline()));
    }

    @Override
    public boolean negated() {
        return match.negated();
    }
}
