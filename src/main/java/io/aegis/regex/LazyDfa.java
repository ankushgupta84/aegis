package io.aegis.regex;

import io.aegis.regex.RegexNode.Kind;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Answers one question fast: does the regex match anywhere in the text? One table lookup per
 * byte, against the 20 to 50 ns a byte RE2/J's NFA simulation costs. It does not say where the
 * match is; when the answer is yes, the caller runs RE2/J for that.
 *
 * <p>How it works: the DFA's states are sets of NFA instructions, built on first use and kept
 * (RE2's lazy DFA). The search is unanchored, so the NFA's start is added at every position.
 * Assertions that look backwards ({@code ^}) are settled when a state is built, from what the
 * state records about the previous byte; assertions that look ahead ({@code $}, {@code \b}) stay
 * pending in the state and are settled on the next byte, or at the end of the text.
 *
 * <p>Thread safety: one instance serves every thread. States are interned in a concurrent map
 * and are immutable apart from their transition arrays, which are filled racily. A racing reader
 * sees either null, and computes the same transition itself, or a fully constructed state, which
 * final fields guarantee.
 *
 * <p>Memory: at most {@link #MAX_STATES} states. A search that would need more answers
 * {@link Answer#UNKNOWN}, and the caller runs RE2/J instead.
 */
public final class LazyDfa {

    public enum Answer { MATCH, NO_MATCH, UNKNOWN }

    static final int MAX_STATES = 1_000;

    private final Program program;
    private final int[] classOf;
    private final int[] representative;
    private final ConcurrentHashMap<Key, State> states = new ConcurrentHashMap<>();
    private final State initial;
    /** Returned by a transition when the match ended just before the byte. */
    private final State matched;

    private LazyDfa(Program program) {
        this.program = program;
        this.classOf = new int[256];
        this.representative = byteClasses(program, classOf);
        this.matched = new State(new int[0], 0, true, true, 0);
        this.initial = build(seeds(program.start()), Context.BEGIN_TEXT);
    }

    /**
     * Compiles a regex in RE2 syntax, or returns empty when it uses a form this automaton does not
     * handle. The regex must already compile on RE2/J with the same flags.
     */
    public static Optional<LazyDfa> compile(String regex, boolean ignoreCase, boolean dotAll, boolean multiline) {
        try {
            return Optional.of(new LazyDfa(Program.compile(RegexParser.parse(regex, ignoreCase, dotAll, multiline))));
        } catch (UnsupportedRegexException e) {
            return Optional.empty();
        }
    }

    /** Searches {@code text} from {@code from} to its end, treating {@code from} as the start of the text. */
    public Answer search(CharSequence text, int from) {
        State state = initial;
        if (state.matched) {
            return Answer.MATCH;
        }
        for (int i = from; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c > 0xFF) {
                return Answer.UNKNOWN;
            }
            int byteClass = classOf[c];
            State next = state.next[byteClass];
            if (next == null) {
                next = transition(state, representative[byteClass]);
                if (next == null) {
                    return Answer.UNKNOWN;
                }
                state.next[byteClass] = next;
            }
            if (next.matched) {
                return Answer.MATCH;
            }
            state = next;
        }
        return state.matchesAtEnd ? Answer.MATCH : Answer.NO_MATCH;
    }

    /** States built so far, for tests and capacity reports. */
    int stateCount() {
        return states.size();
    }

    int byteClassCount() {
        return representative.length;
    }

    // ---- building states ----

    private State transition(State from, int b) {
        Context ahead = from.context.before(b);
        List<Integer> ready = new ArrayList<>();
        if (resolve(from.kernel, ahead, ready)) {
            return matched;
        }
        BitSet seeds = seeds(program.start());
        for (int pc : ready) {
            if (program.set(pc).contains(b)) {
                seeds.set(program.out(pc));
            }
        }
        return build(seeds, Context.after(b));
    }

    /**
     * Follows the kernel through assertions now decidable with the next byte known. Collects the
     * byte tests reached into {@code ready}; returns true if the match instruction is reached.
     */
    private boolean resolve(int[] kernel, Context context, List<Integer> ready) {
        BitSet visited = new BitSet(program.size());
        int[] stack = new int[3 * program.size() + 1]; // each instruction pushes at most two
        int top = 0;
        for (int pc : kernel) {
            stack[top++] = pc;
        }
        while (top > 0) {
            int pc = stack[--top];
            if (visited.get(pc)) {
                continue;
            }
            visited.set(pc);
            switch (program.op(pc)) {
                case MATCH -> {
                    return true;
                }
                case BYTES -> ready.add(pc);
                case SPLIT -> {
                    stack[top++] = program.alternate(pc);
                    stack[top++] = program.out(pc);
                }
                case ASSERT -> {
                    if (context.satisfies(program.kind(pc))) {
                        stack[top++] = program.out(pc);
                    }
                }
            }
        }
        return false;
    }

    /** Interns the state reached from {@code seeds} when only the previous byte is known. */
    private State build(BitSet seeds, Context context) {
        BitSet kernel = new BitSet(program.size());
        boolean reachesMatch = closeOverPast(seeds, context, kernel);
        int[] pcs = kernel.stream().toArray();
        Key key = new Key(pcs, context.bits, reachesMatch);
        State existing = states.get(key);
        if (existing != null) {
            return existing;
        }
        if (states.size() >= MAX_STATES) {
            return null;
        }
        boolean matchesAtEnd = reachesMatch || resolve(pcs, context.atEnd(), new ArrayList<>());
        return states.computeIfAbsent(key, k -> new State(pcs, context.bits, reachesMatch, matchesAtEnd, representative.length));
    }

    /**
     * Follows forks and backward-looking assertions from {@code seeds}. Byte tests and
     * forward-looking assertions go into {@code kernel}; returns true if the match is reached.
     */
    private boolean closeOverPast(BitSet seeds, Context context, BitSet kernel) {
        BitSet visited = new BitSet(program.size());
        int[] stack = new int[3 * program.size() + 1]; // each instruction pushes at most two
        int top = 0;
        for (int pc = seeds.nextSetBit(0); pc >= 0; pc = seeds.nextSetBit(pc + 1)) {
            stack[top++] = pc;
        }
        boolean reachesMatch = false;
        while (top > 0) {
            int pc = stack[--top];
            if (visited.get(pc)) {
                continue;
            }
            visited.set(pc);
            switch (program.op(pc)) {
                case MATCH -> reachesMatch = true;
                case BYTES -> kernel.set(pc);
                case SPLIT -> {
                    stack[top++] = program.alternate(pc);
                    stack[top++] = program.out(pc);
                }
                case ASSERT -> {
                    Kind kind = program.kind(pc);
                    if (Context.looksAhead(kind)) {
                        kernel.set(pc);
                    } else if (context.satisfies(kind)) {
                        stack[top++] = program.out(pc);
                    }
                }
            }
        }
        return reachesMatch;
    }

    private static BitSet seeds(int pc) {
        BitSet seeds = new BitSet();
        seeds.set(pc);
        return seeds;
    }

    /**
     * Partitions the 256 bytes into classes no instruction can tell apart, so a state's
     * transition array has one slot per class. Newline and word bytes are always split out,
     * because assertions test them. Returns one representative byte per class.
     */
    private static int[] byteClasses(Program program, int[] classOf) {
        List<ByteSet> separators = new ArrayList<>();
        separators.add(ByteSet.of('\n'));
        separators.add(ByteSet.range(0, 255));
        ByteSet word = new ByteSet();
        for (int b = 0; b < 256; b++) {
            if (RegexParser.isWordByte(b)) {
                word.add(b);
            }
        }
        separators.add(word);
        for (int pc = 0; pc < program.size(); pc++) {
            if (program.op(pc) == Program.Op.BYTES) {
                separators.add(program.set(pc));
            }
        }
        // Each byte's signature is which separators contain it; equal signatures share a class.
        Map<String, Integer> classBySignature = new HashMap<>();
        List<Integer> representatives = new ArrayList<>();
        for (int b = 0; b < 256; b++) {
            StringBuilder signature = new StringBuilder(separators.size());
            for (ByteSet separator : separators) {
                signature.append(separator.contains(b) ? '1' : '0');
            }
            int byteValue = b;
            classOf[b] = classBySignature.computeIfAbsent(signature.toString(), s -> {
                representatives.add(byteValue);
                return representatives.size() - 1;
            });
        }
        return representatives.stream().mapToInt(Integer::intValue).toArray();
    }

    // ---- state and context ----

    private static final class State {
        final int[] kernel;
        final Context context;
        /** The match was reached on building this state: the text matches whatever follows. */
        final boolean matched;
        /** The text matches if it ends in this state. */
        final boolean matchesAtEnd;
        /** Indexed by byte class; null until first taken. Written racily, see the class comment. */
        final State[] next;

        State(int[] kernel, int contextBits, boolean matched, boolean matchesAtEnd, int classCount) {
            this.kernel = kernel;
            this.context = Context.of(contextBits);
            this.matched = matched;
            this.matchesAtEnd = matchesAtEnd;
            this.next = new State[classCount];
        }
    }

    private record Key(int[] kernel, int contextBits, boolean matched) {
        @Override
        public boolean equals(Object other) {
            return other instanceof Key key && contextBits == key.contextBits && matched == key.matched
                    && Arrays.equals(kernel, key.kernel);
        }

        @Override
        public int hashCode() {
            return 31 * (31 * Arrays.hashCode(kernel) + contextBits) + (matched ? 1 : 0);
        }
    }

    /**
     * What is known around a position: the byte before it (as flags), and, once known, the byte
     * after it ({@link #NEXT_UNKNOWN} until then, {@link #NEXT_END} at the end of the text).
     */
    private record Context(int bits, int next) {
        static final int AT_TEXT_START = 1;
        static final int AFTER_NEWLINE = 2;
        static final int AFTER_WORD = 4;
        static final int NEXT_UNKNOWN = -1;
        static final int NEXT_END = -2;

        static final Context BEGIN_TEXT = new Context(AT_TEXT_START | AFTER_NEWLINE, NEXT_UNKNOWN);

        static Context of(int bits) {
            return new Context(bits, NEXT_UNKNOWN);
        }

        static Context after(int b) {
            return new Context((b == '\n' ? AFTER_NEWLINE : 0) | (RegexParser.isWordByte(b) ? AFTER_WORD : 0), NEXT_UNKNOWN);
        }

        Context before(int b) {
            return new Context(bits, b);
        }

        Context atEnd() {
            return new Context(bits, NEXT_END);
        }

        static boolean looksAhead(Kind kind) {
            return kind != Kind.BEGIN_TEXT && kind != Kind.BEGIN_LINE;
        }

        boolean satisfies(Kind kind) {
            boolean afterWord = (bits & AFTER_WORD) != 0;
            boolean nextWord = next >= 0 && RegexParser.isWordByte(next);
            return switch (kind) {
                case BEGIN_TEXT -> (bits & AT_TEXT_START) != 0;
                case BEGIN_LINE -> (bits & AFTER_NEWLINE) != 0;
                case END_TEXT -> next == NEXT_END;
                case END_LINE -> next == NEXT_END || next == '\n';
                case WORD_BOUNDARY -> afterWord != nextWord;
                case NOT_WORD_BOUNDARY -> afterWord == nextWord;
            };
        }
    }
}
