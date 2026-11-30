package io.aegis.waf;

import io.aegis.rules.ByteTestMatch;

/** A compiled {@code byte_test}. */
record ByteTestStep(int viewId, ByteTestMatch match) implements Step {

    @Override
    public boolean negated() {
        return false;
    }
}
