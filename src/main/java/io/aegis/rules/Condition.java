package io.aegis.rules;

import io.aegis.http.RuleBuffer;
import java.util.List;

/** One test a rule applies to one buffer. A rule matches when all of its conditions hold. */
public sealed interface Condition permits ContentMatch, PcreMatch, SizeMatch, DataAtMatch, ByteTestMatch {

    RuleBuffer buffer();

    /** Transforms applied to the buffer, in order, before this condition looks at it. */
    List<Transform> transforms();

    /** True when the condition holds only if what it looks for is absent ({@code content:!"..."}, {@code isdataat:!N}). Never for a size. */
    boolean negated();
}
