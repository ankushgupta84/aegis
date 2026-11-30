package io.aegis.waf;

import io.aegis.rules.DataAtMatch;

/** A compiled {@code isdataat}. */
record DataAtStep(int viewId, DataAtMatch match) implements Step {

    @Override
    public boolean negated() {
        return match.negated();
    }
}
