package io.aegis.regex;

import io.aegis.regex.RegexNode.Kind;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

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
 * <p>Layout: one flat {@code int[]} table, a row per state, a slot per byte class, so the scan
 * does one dependent load per byte. An entry is the next state's row plus one, {@link #MATCHED}
 * when the text matches whatever follows, or {@link #UNBUILT}. Each row ends with a slot that is
 * 1 when the text matches if it ends in that state.
 *
 * <p>Thread safety: one instance serves every thread. The table is copy-on-write: building a
 * transition, which is rare after warm-up, copies it under a lock and publishes the copy through a
 * volatile field. A published array is never written again, so a reader sees a consistent table
 * with no locking, and every row an entry points to exists in the same array.
 *
 * <p>Memory: at most {@link #MAX_STATES} states. A search that would need more answers
 * {@link Answer#UNKNOWN}, and the caller runs RE2/J instead.
 */
public final class LazyDfa {

    public enum Answer { MATCH, NO_MATCH, UNKNOWN }

    static final int MAX_STATES = 1_000;

    /** Table entry: the transition has not been built. */
    private static final int UNBUILT = 0;
    /** Table entry: the match was reached, so the text matches whatever follows. */
    private static final int MATCHED = -1;
    /** Returned by {@link #intern} when the state limit is reached. */
    private static final int FULL = -2;

    private final Program program;
    private final int[] classOf;
    private final int[] representative;
    private final int rowWidth;
    private final int endSlot;
    private final int initialEntry;
    /** Copy-on-write; see the class comment. */
    private volatile int[] table = new int[0];

    // Guarded by this: what each row stands for.
    private final Map<Key, Integer> entryByKey = new HashMap<>();
    private final List<int[]> kernels = new ArrayList<>();
    private final List<Integer> contexts = new ArrayList<>();

    private LazyDfa(Program program) {
        this.program = program;
        this.classOf = new int[256];
        this.representative = byteClasses(program, classOf);
        this.endSlot = representative.length;
        this.rowWidth = representative.length + 1;
        synchronized (this) {
            this.initialEntry = intern(seeds(program.start()), Context.BEGIN_TEXT);
        }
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
    public Answer search(String text, int from) {
        if (initialEntry == MATCHED) {
            return Answer.MATCH;
        }
        int[] t = table;
        int row = initialEntry - 1;
        int length = text.length();
        for (int i = from; i < length; i++) {
            char c = text.charAt(i);
            if (c > 0xFF) {
                return Answer.UNKNOWN;
            }
            int byteClass = classOf[c];
            int next = t[row + byteClass];
            if (next == UNBUILT) {
                t = fill(row, byteClass);
                if (t == null) {
                    return Answer.UNKNOWN;
                }
                next = t[row + byteClass];
            }
            if (next == MATCHED) {
                return Answer.MATCH;
            }
            row = next - 1;
        }
        return t[row + endSlot] == 1 ? Answer.MATCH : Answer.NO_MATCH;
    }

    /** States built so far, for tests and capacity reports. */
    synchronized int stateCount() {
        return kernels.size();
    }

    int byteClassCount() {
        return representative.length;
    }

    // ---- building states ----

    /** Builds one transition and returns the table that holds it, or null when the state limit is reached. */
    private synchronized int[] fill(int row, int byteClass) {
        if (table[row + byteClass] != UNBUILT) {
            return table; // another thread built it first
        }
        int target = transition(row / rowWidth, representative[byteClass]);
        if (target == FULL) {
            return null;
        }
        int[] next = table.clone();
        next[row + byteClass] = target;
        table = next;
        return next;
    }

    /** The entry for the state after byte {@code b} from state {@code state}. Caller holds the lock. */
    private int transition(int state, int b) {
        Context ahead = Context.of(contexts.get(state)).before(b);
        List<Integer> ready = new ArrayList<>();
        if (resolve(kernels.get(state), ahead, ready)) {
            return MATCHED;
        }
        BitSet seeds = seeds(program.start());
        for (int pc : ready) {
            if (program.set(pc).contains(b)) {
                seeds.set(program.out(pc));
            }
        }
        return intern(seeds, Context.after(b));
    }

    /**
     * The entry for the state reached from {@code seeds} when only the previous byte is known,
     * adding a row if it is new. Caller holds the lock.
     */
    private int intern(BitSet seeds, Context context) {
        BitSet kernel = new BitSet(program.size());
        if (closeOverPast(seeds, context, kernel)) {
            return MATCHED;
        }
        int[] pcs = kernel.stream().toArray();
        Key key = new Key(pcs, context.bits);
        Integer existing = entryByKey.get(key);
        if (existing != null) {
            return existing;
        }
        if (kernels.size() >= MAX_STATES) {
            return FULL;
        }
        int row = kernels.size() * rowWidth;
        kernels.add(pcs);
        contexts.add(context.bits);
        int[] grown = Arrays.copyOf(table, row + rowWidth);
        grown[row + endSlot] = resolve(pcs, context.atEnd(), new ArrayList<>()) ? 1 : 0;
        table = grown;
        entryByKey.put(key, row + 1);
        return row + 1;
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

    private record Key(int[] kernel, int contextBits) {
        @Override
        public boolean equals(Object other) {
            return other instanceof Key key && contextBits == key.contextBits && Arrays.equals(kernel, key.kernel);
        }

        @Override
        public int hashCode() {
            return 31 * Arrays.hashCode(kernel) + contextBits;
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
