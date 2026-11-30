package io.aegis.rules;

/**
 * A test on a length, written in Suricata's integer syntax, as {@code bsize} and {@code urilen}
 * take it.
 *
 * <p>The grammar follows Suricata 7's parser ({@code rust/src/detect/uint.rs}), not its manual,
 * where the two disagree:
 * <ul>
 *   <li>{@code N} or {@code =N}: equal; {@code !N} or {@code !=N}: not equal;
 *   <li>{@code <N}, {@code <=N}, {@code >N}, {@code >=N};
 *   <li>{@code A<>B} or {@code A-B}: strictly between, so {@code 5<>10} holds for 6 to 9. The
 *       manual calls {@code bsize} ranges inclusive; the code that runs is exclusive.
 * </ul>
 * Numbers are decimal. Spaces may surround each part. A test that can never hold, or always
 * holds, is refused as Suricata refuses it: {@code <0}, {@code >=0}, {@code >max}, {@code <=max},
 * and a range with nothing strictly inside it.
 *
 * @param low  the bound for one-sided tests, or the lower bound of a range
 * @param high the upper bound of a range; unused otherwise
 */
public record SizeTest(Mode mode, long low, long high) {

    public enum Mode { EQUAL, NOT_EQUAL, LESS, LESS_OR_EQUAL, GREATER, GREATER_OR_EQUAL, BETWEEN }

    /** Longest first, so {@code >=} is not read as {@code >} followed by {@code =5}. */
    private static final String[] OPERATORS = {">=", "<=", "!=", ">", "<", "!", "="};
    private static final Mode[] OPERATOR_MODES = {Mode.GREATER_OR_EQUAL, Mode.LESS_OR_EQUAL, Mode.NOT_EQUAL,
        Mode.GREATER, Mode.LESS, Mode.NOT_EQUAL, Mode.EQUAL};

    /** True when {@code size} passes the test. */
    public boolean holds(long size) {
        return switch (mode) {
            case EQUAL -> size == low;
            case NOT_EQUAL -> size != low;
            case LESS -> size < low;
            case LESS_OR_EQUAL -> size <= low;
            case GREATER -> size > low;
            case GREATER_OR_EQUAL -> size >= low;
            case BETWEEN -> size > low && size < high;
        };
    }

    /**
     * Parses {@code text}, whose numbers may not exceed {@code max}.
     *
     * @throws IllegalArgumentException with the reason, when the text is not a valid test
     */
    public static SizeTest parse(String text, long max) {
        String value = spaceless(text);
        int range = value.indexOf("<>");
        int rangeLength = 2;
        if (range < 0) {
            range = value.indexOf('-', 1); // a leading '-' is a negative number, refused below
            rangeLength = 1;
        }
        if (range > 0) {
            long low = number(value.substring(0, range), max, text);
            long high = number(value.substring(range + rangeLength), max, text);
            if (high - low <= 1) {
                throw new IllegalArgumentException("range '" + text + "' holds no value strictly between its bounds");
            }
            return new SizeTest(Mode.BETWEEN, low, high);
        }
        for (int i = 0; i < OPERATORS.length; i++) {
            if (value.startsWith(OPERATORS[i])) {
                long bound = number(value.substring(OPERATORS[i].length()), max, text);
                return checked(OPERATOR_MODES[i], bound, max, text);
            }
        }
        return new SizeTest(Mode.EQUAL, number(value, max, text), 0);
    }

    private static SizeTest checked(Mode mode, long bound, long max, String text) {
        boolean vacuous = switch (mode) {
            case LESS, GREATER_OR_EQUAL -> bound == 0;
            case GREATER, LESS_OR_EQUAL -> bound == max;
            default -> false;
        };
        if (vacuous) {
            throw new IllegalArgumentException("'" + text + "' always or never holds");
        }
        return new SizeTest(mode, bound, 0);
    }

    /** Trims spaces only: Suricata allows a space around each part, and no other whitespace. */
    private static String spaceless(String text) {
        int start = 0;
        int end = text.length();
        while (start < end && text.charAt(start) == ' ') {
            start++;
        }
        while (end > start && text.charAt(end - 1) == ' ') {
            end--;
        }
        return text.substring(start, end);
    }

    private static long number(String digits, long max, String text) {
        String trimmed = spaceless(digits);
        if (trimmed.isEmpty() || !trimmed.chars().allMatch(c -> c >= '0' && c <= '9')) {
            throw new IllegalArgumentException("'" + text + "' is not a size test");
        }
        try {
            long value = Long.parseLong(trimmed);
            if (value > max) {
                throw new IllegalArgumentException("'" + text + "' exceeds " + max);
            }
            return value;
        } catch (NumberFormatException tooLong) {
            throw new IllegalArgumentException("'" + text + "' exceeds " + max);
        }
    }
}
