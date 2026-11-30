package io.aegis.rules;

import io.aegis.http.RuleBuffer;
import java.util.List;

/**
 * A test on the length of a buffer: Suricata's {@code bsize} on the sticky buffer, measured after
 * its transforms, or {@code urilen} on the URI. It reads no position and moves none, so it may
 * stand anywhere among a rule's conditions.
 */
public record SizeMatch(RuleBuffer buffer, List<Transform> transforms, SizeTest size) implements Condition {

    public SizeMatch {
        transforms = List.copyOf(transforms);
    }

    /** Never: a size test that must fail is written with its own operator, such as {@code !=}. */
    @Override
    public boolean negated() {
        return false;
    }
}
