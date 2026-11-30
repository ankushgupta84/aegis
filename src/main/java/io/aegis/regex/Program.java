package io.aegis.regex;

import io.aegis.regex.RegexNode.Alternation;
import io.aegis.regex.RegexNode.Assertion;
import io.aegis.regex.RegexNode.Bytes;
import io.aegis.regex.RegexNode.Concat;
import io.aegis.regex.RegexNode.Empty;
import io.aegis.regex.RegexNode.Kind;
import io.aegis.regex.RegexNode.Repeat;
import java.util.ArrayList;
import java.util.List;

/**
 * A Thompson NFA: a list of instructions, each a byte test, a fork, a zero-width assertion, or the
 * match. Built back to front, so every instruction's successors exist when it is created.
 * Immutable once built.
 */
final class Program {

    enum Op { BYTES, SPLIT, ASSERT, MATCH }

    /** Bounded repeats are copied out, so a large count can make a large program. */
    static final int MAX_INSTRUCTIONS = 20_000;

    private final List<Op> ops = new ArrayList<>();
    private final List<ByteSet> sets = new ArrayList<>();
    private final List<Kind> kinds = new ArrayList<>();
    private final List<Integer> outs = new ArrayList<>();
    private final List<Integer> alternates = new ArrayList<>();
    private int start;

    private Program() {
    }

    static Program compile(RegexNode node) {
        Program program = new Program();
        int match = program.add(Op.MATCH, null, null, -1, -1);
        program.start = program.emit(node, match);
        return program;
    }

    int start() {
        return start;
    }

    int size() {
        return ops.size();
    }

    Op op(int pc) {
        return ops.get(pc);
    }

    ByteSet set(int pc) {
        return sets.get(pc);
    }

    Kind kind(int pc) {
        return kinds.get(pc);
    }

    int out(int pc) {
        return outs.get(pc);
    }

    int alternate(int pc) {
        return alternates.get(pc);
    }

    /** Emits {@code node} so that it continues at {@code next}; returns its first instruction. */
    private int emit(RegexNode node, int next) {
        return switch (node) {
            case Empty e -> next;
            case Bytes b -> add(Op.BYTES, b.set(), null, next, -1);
            case Assertion a -> add(Op.ASSERT, null, a.kind(), next, -1);
            case Concat c -> {
                int pc = next;
                for (int i = c.parts().size() - 1; i >= 0; i--) {
                    pc = emit(c.parts().get(i), pc);
                }
                yield pc;
            }
            case Alternation a -> {
                int pc = emit(a.options().getLast(), next);
                for (int i = a.options().size() - 2; i >= 0; i--) {
                    pc = add(Op.SPLIT, null, null, emit(a.options().get(i), next), pc);
                }
                yield pc;
            }
            case Repeat r -> emitRepeat(r, next);
        };
    }

    private int emitRepeat(Repeat repeat, int next) {
        int tail;
        if (repeat.max() == Repeat.UNBOUNDED) {
            // loop: SPLIT(body -> loop, next)
            int loop = add(Op.SPLIT, null, null, -1, next);
            outs.set(loop, emit(repeat.node(), loop));
            tail = loop;
        } else {
            // (x(x(x)?)?)? for the optional copies
            tail = next;
            for (int i = 0; i < repeat.max() - repeat.min(); i++) {
                tail = add(Op.SPLIT, null, null, emit(repeat.node(), tail), next);
            }
        }
        for (int i = 0; i < repeat.min(); i++) {
            tail = emit(repeat.node(), tail);
        }
        return tail;
    }

    private int add(Op op, ByteSet set, Kind kind, int out, int alternate) {
        if (ops.size() >= MAX_INSTRUCTIONS) {
            throw new UnsupportedRegexException("program over " + MAX_INSTRUCTIONS + " instructions");
        }
        ops.add(op);
        sets.add(set);
        kinds.add(kind);
        outs.add(out);
        alternates.add(alternate);
        return ops.size() - 1;
    }
}
