package io.aegis.waf;

import io.aegis.rules.SizeMatch;

/** A compiled {@code bsize} or {@code urilen}: the length of a view, tested against a bound. */
record SizeStep(int viewId, SizeMatch match) implements Step {

    boolean holdsFor(String view) {
        return match.size().holds(view.length());
    }

    @Override
    public boolean negated() {
        return false;
    }
}
