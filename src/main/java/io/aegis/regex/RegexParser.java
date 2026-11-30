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
import java.util.Map;

/**
 * Parses RE2 syntax, as RE2/J accepts it with Perl flags, into a {@link RegexNode}.
 *
 * <p>The caller has already proved that RE2/J compiles the expression, so this parser need not
 * report syntax errors well; it only has to agree with RE2/J on every expression it accepts. Any
 * form it does not handle (Unicode classes, chars above U+00FF, unknown escapes) is refused with
 * {@link UnsupportedRegexException}, and the regex then runs on RE2/J alone.
 *
 * <p>RE2 semantics kept here, because they differ from PCRE: {@code $} without the multiline flag
 * matches only at the very end; {@code \s} is {@code [\t\n\f\r ]} without {@code \v}; a negated
 * class matches a newline; case folding under {@code (?i)} follows Unicode simple folding, which
 * within Latin-1 pairs A–Z with a–z and À–Þ with à–þ (except × and ÷).
 */
final class RegexParser {

    /** RE2's own cap; larger counts are syntax errors there. */
    private static final int MAX_REPEAT = 1000;

    private static final ByteSet DIGIT = ByteSet.range('0', '9');
    private static final ByteSet SPACE = ByteSet.of('\t', '\n', '\f', '\r', ' ');
    private static final ByteSet WORD = word();
    private static final Map<String, ByteSet> POSIX = posixClasses();

    private final String regex;
    private int pos;
    private boolean ignoreCase;
    private boolean dotAll;
    private boolean multiline;

    private RegexParser(String regex, boolean ignoreCase, boolean dotAll, boolean multiline) {
        this.regex = regex;
        this.ignoreCase = ignoreCase;
        this.dotAll = dotAll;
        this.multiline = multiline;
    }

    static RegexNode parse(String regex, boolean ignoreCase, boolean dotAll, boolean multiline) {
        RegexParser parser = new RegexParser(regex, ignoreCase, dotAll, multiline);
        RegexNode node = parser.alternation();
        if (parser.pos != regex.length()) {
            throw new UnsupportedRegexException("unbalanced ')' at " + parser.pos);
        }
        return node;
    }

    static boolean isWordByte(int b) {
        return WORD.contains(b);
    }

    // ---- structure ----

    private RegexNode alternation() {
        List<RegexNode> options = new ArrayList<>();
        options.add(concat());
        while (peekIs('|')) {
            pos++;
            options.add(concat());
        }
        return options.size() == 1 ? options.getFirst() : new Alternation(options);
    }

    private RegexNode concat() {
        List<RegexNode> parts = new ArrayList<>();
        while (pos < regex.length() && !peekIs('|') && !peekIs(')')) {
            RegexNode atom = atom();
            if (atom != null) {
                parts.add(quantified(atom));
            }
        }
        return switch (parts.size()) {
            case 0 -> new Empty();
            case 1 -> parts.getFirst();
            default -> new Concat(parts);
        };
    }

    private RegexNode quantified(RegexNode atom) {
        RegexNode node = atom;
        while (pos < regex.length()) {
            char c = regex.charAt(pos);
            int min;
            int max;
            if (c == '*') {
                min = 0;
                max = Repeat.UNBOUNDED;
                pos++;
            } else if (c == '+') {
                min = 1;
                max = Repeat.UNBOUNDED;
                pos++;
            } else if (c == '?') {
                min = 0;
                max = 1;
                pos++;
            } else if (c == '{') {
                int[] bounds = countedRepeat();
                if (bounds == null) {
                    return node;
                }
                min = bounds[0];
                max = bounds[1];
            } else {
                return node;
            }
            if (peekIs('?')) {
                pos++; // non-greedy: irrelevant to whether a match exists
            }
            node = new Repeat(node, min, max);
        }
        return node;
    }

    /** Reads {n}, {n,} or {n,m} at pos; returns null, consuming nothing, when the brace is a literal. */
    private int[] countedRepeat() {
        int start = pos;
        int p = pos + 1;
        int digitsStart = p;
        while (p < regex.length() && isDigit(regex.charAt(p))) {
            p++;
        }
        if (p == digitsStart || p >= regex.length()) {
            return null;
        }
        int min = boundedInt(regex.substring(digitsStart, p));
        int max = min;
        if (regex.charAt(p) == ',') {
            p++;
            int maxStart = p;
            while (p < regex.length() && isDigit(regex.charAt(p))) {
                p++;
            }
            max = p == maxStart ? Repeat.UNBOUNDED : boundedInt(regex.substring(maxStart, p));
        }
        if (p >= regex.length() || regex.charAt(p) != '}') {
            return null;
        }
        if (min > MAX_REPEAT || max > MAX_REPEAT || (max != Repeat.UNBOUNDED && max < min)) {
            throw new UnsupportedRegexException("repeat count out of range at " + start);
        }
        pos = p + 1;
        return new int[] {min, max};
    }

    private static int boundedInt(String digits) {
        return digits.length() > 4 ? Integer.MAX_VALUE : Integer.parseInt(digits);
    }

    /** One atom, or null for a construct that only changes flags. */
    private RegexNode atom() {
        char c = regex.charAt(pos);
        switch (c) {
            case '(' -> {
                return group();
            }
            case '[' -> {
                pos++;
                return new Bytes(bracketClass());
            }
            case '.' -> {
                pos++;
                return new Bytes(dotAll ? ByteSet.range(0, 255) : ByteSet.of('\n').complement());
            }
            case '^' -> {
                pos++;
                return new Assertion(multiline ? Kind.BEGIN_LINE : Kind.BEGIN_TEXT);
            }
            case '$' -> {
                pos++;
                return new Assertion(multiline ? Kind.END_LINE : Kind.END_TEXT);
            }
            case '\\' -> {
                return escape();
            }
            case '*', '+', '?' -> throw new UnsupportedRegexException("repetition with no argument at " + pos);
            default -> {
                pos++;
                return literal(c);
            }
        }
    }

    private RegexNode group() {
        pos++; // (
        if (!peekIs('?')) {
            return groupBody(); // capturing; captures do not matter here
        }
        pos++;
        if (peekIs('P') || peekIs('<')) {
            int close = regex.indexOf('>', pos);
            if (close < 0) {
                throw new UnsupportedRegexException("unterminated group name");
            }
            pos = close + 1;
            return groupBody();
        }
        boolean saveIgnoreCase = ignoreCase;
        boolean saveDotAll = dotAll;
        boolean saveMultiline = multiline;
        boolean negate = false;
        while (pos < regex.length()) {
            char f = regex.charAt(pos++);
            switch (f) {
                case 'i' -> ignoreCase = !negate;
                case 's' -> dotAll = !negate;
                case 'm' -> multiline = !negate;
                case 'U' -> {
                    // ungreedy: irrelevant to whether a match exists
                }
                case '-' -> negate = true;
                case ')' -> {
                    return null; // (?flags): applies to the rest of the enclosing group
                }
                case ':' -> {
                    RegexNode body = groupBody();
                    ignoreCase = saveIgnoreCase;
                    dotAll = saveDotAll;
                    multiline = saveMultiline;
                    return body;
                }
                default -> throw new UnsupportedRegexException("group flag '" + f + "'");
            }
        }
        throw new UnsupportedRegexException("unterminated group");
    }

    /** The inside of a group up to its ')'. Flags set inside, as in (a(?i)b), end with the group. */
    private RegexNode groupBody() {
        boolean saveIgnoreCase = ignoreCase;
        boolean saveDotAll = dotAll;
        boolean saveMultiline = multiline;
        RegexNode body = alternation();
        if (!peekIs(')')) {
            throw new UnsupportedRegexException("missing ')'");
        }
        pos++;
        ignoreCase = saveIgnoreCase;
        dotAll = saveDotAll;
        multiline = saveMultiline;
        return body;
    }

    // ---- escapes ----

    private RegexNode escape() {
        if (pos + 1 >= regex.length()) {
            throw new UnsupportedRegexException("trailing backslash");
        }
        char c = regex.charAt(pos + 1);
        switch (c) {
            case 'A' -> {
                pos += 2;
                return new Assertion(Kind.BEGIN_TEXT);
            }
            case 'z' -> {
                pos += 2;
                return new Assertion(Kind.END_TEXT);
            }
            case 'b' -> {
                pos += 2;
                return new Assertion(Kind.WORD_BOUNDARY);
            }
            case 'B' -> {
                pos += 2;
                return new Assertion(Kind.NOT_WORD_BOUNDARY);
            }
            case 'Q' -> {
                return quotedLiteral();
            }
            case 'd', 'D', 's', 'S', 'w', 'W' -> {
                pos += 2;
                return new Bytes(perlClass(c));
            }
            default -> {
                return literal(escapedChar());
            }
        }
    }

    private RegexNode quotedLiteral() {
        pos += 2; // \Q
        int end = regex.indexOf("\\E", pos);
        String quoted = end < 0 ? regex.substring(pos) : regex.substring(pos, end);
        pos = end < 0 ? regex.length() : end + 2;
        List<RegexNode> parts = new ArrayList<>();
        for (int i = 0; i < quoted.length(); i++) {
            parts.add(literal(quoted.charAt(i)));
        }
        return parts.isEmpty() ? new Empty() : parts.size() == 1 ? parts.getFirst() : new Concat(parts);
    }

    /** A backslash escape that stands for one char, at pos; consumes it. */
    private int escapedChar() {
        char c = regex.charAt(pos + 1);
        pos += 2;
        switch (c) {
            case 'a':
                return 7;
            case 'f':
                return '\f';
            case 't':
                return '\t';
            case 'n':
                return '\n';
            case 'r':
                return '\r';
            case 'v':
                return 0x0B;
            case 'x':
                return hexEscape();
            case '1', '2', '3', '4', '5', '6', '7':
                if (pos >= regex.length() || !isOctal(regex.charAt(pos))) {
                    throw new UnsupportedRegexException("backreference");
                }
                return octal(c - '0');
            case '0':
                return octal(0);
            default:
                if (c < 0x80 && !Character.isLetterOrDigit(c)) {
                    return c;
                }
                throw new UnsupportedRegexException("escape \\" + c);
        }
    }

    /** Up to two more octal digits after the first, as RE2 reads them. */
    private int octal(int first) {
        int value = first;
        for (int i = 0; i < 2 && pos < regex.length() && isOctal(regex.charAt(pos)); i++) {
            value = value * 8 + regex.charAt(pos++) - '0';
        }
        return value;
    }

    private int hexEscape() {
        if (peekIs('{')) {
            int close = regex.indexOf('}', pos);
            if (close < 0) {
                throw new UnsupportedRegexException("unterminated \\x{");
            }
            String digits = regex.substring(pos + 1, close);
            pos = close + 1;
            if (digits.isEmpty() || digits.length() > 8) {
                throw new UnsupportedRegexException("bad \\x{}");
            }
            return Integer.parseInt(digits, 16);
        }
        if (pos + 2 > regex.length()) {
            throw new UnsupportedRegexException("short \\x");
        }
        int value = Integer.parseInt(regex.substring(pos, pos + 2), 16);
        pos += 2;
        return value;
    }

    // ---- classes ----

    private ByteSet bracketClass() {
        boolean negated = false;
        if (peekIs('^')) {
            negated = true;
            pos++;
        }
        ByteSet set = new ByteSet();
        boolean first = true;
        while (pos < regex.length() && (first || regex.charAt(pos) != ']')) {
            first = false;
            if (regex.startsWith("[:", pos)) {
                int close = regex.indexOf(":]", pos + 2);
                if (close >= 0) {
                    set.addAll(posixClass(regex.substring(pos + 2, close)));
                    pos = close + 2;
                    continue;
                }
            }
            if (regex.charAt(pos) == '\\' && pos + 1 < regex.length() && "dDsSwW".indexOf(regex.charAt(pos + 1)) >= 0) {
                set.addAll(perlClass(regex.charAt(pos + 1)));
                pos += 2;
                continue;
            }
            int lo = classChar();
            int hi = lo;
            if (pos + 1 < regex.length() && regex.charAt(pos) == '-' && regex.charAt(pos + 1) != ']') {
                pos++;
                hi = classChar();
                if (hi < lo) {
                    throw new UnsupportedRegexException("bad range");
                }
            }
            set.addAll(folded(ByteSet.range(lo, hi)));
        }
        if (!peekIs(']')) {
            throw new UnsupportedRegexException("missing ']'");
        }
        pos++;
        return negated ? set.complement() : set;
    }

    private int classChar() {
        char c = regex.charAt(pos);
        if (c != '\\') {
            pos++;
            return requireByte(c);
        }
        if (pos + 1 >= regex.length()) {
            throw new UnsupportedRegexException("trailing backslash");
        }
        return requireByte(escapedChar());
    }

    private ByteSet posixClass(String name) {
        boolean negated = name.startsWith("^");
        ByteSet set = POSIX.get(negated ? name.substring(1) : name);
        if (set == null) {
            throw new UnsupportedRegexException("POSIX class " + name);
        }
        ByteSet result = folded(set);
        return negated ? result.complement() : result;
    }

    private ByteSet perlClass(char c) {
        ByteSet positive = switch (Character.toLowerCase(c)) {
            case 'd' -> DIGIT;
            case 's' -> SPACE;
            default -> WORD;
        };
        ByteSet result = folded(positive);
        return Character.isUpperCase(c) ? result.complement() : result;
    }

    // ---- literals and case ----

    private RegexNode literal(int c) {
        return new Bytes(folded(ByteSet.of(requireByte(c))));
    }

    private static int requireByte(int c) {
        if (c > 0xFF) {
            throw new UnsupportedRegexException("char U+%04X is not a byte".formatted(c));
        }
        return c;
    }

    /** Under (?i), adds each member's other case where that case is itself a byte. */
    private ByteSet folded(ByteSet set) {
        if (!ignoreCase) {
            return set;
        }
        ByteSet result = set.copy();
        for (int b = 0; b < 256; b++) {
            if (set.contains(b)) {
                int lower = Character.toLowerCase(b);
                int upper = Character.toUpperCase(b);
                if (lower <= 0xFF) {
                    result.add(lower);
                }
                if (upper <= 0xFF) {
                    result.add(upper);
                }
            }
        }
        return result;
    }

    private boolean peekIs(char c) {
        return pos < regex.length() && regex.charAt(pos) == c;
    }

    private static boolean isDigit(char c) {
        return c >= '0' && c <= '9';
    }

    private static boolean isOctal(char c) {
        return c >= '0' && c <= '7';
    }

    private static ByteSet word() {
        ByteSet set = ByteSet.range('0', '9');
        set.addRange('A', 'Z');
        set.addRange('a', 'z');
        set.add('_');
        return set;
    }

    private static Map<String, ByteSet> posixClasses() {
        ByteSet alpha = ByteSet.range('A', 'Z');
        alpha.addRange('a', 'z');
        ByteSet alnum = alpha.copy();
        alnum.addRange('0', '9');
        ByteSet punct = ByteSet.range('!', '/');
        punct.addRange(':', '@');
        punct.addRange('[', '`');
        punct.addRange('{', '~');
        ByteSet cntrl = ByteSet.range(0, 0x1F);
        cntrl.add(0x7F);
        ByteSet xdigit = ByteSet.range('0', '9');
        xdigit.addRange('A', 'F');
        xdigit.addRange('a', 'f');
        return Map.ofEntries(
                Map.entry("alnum", alnum),
                Map.entry("alpha", alpha),
                Map.entry("ascii", ByteSet.range(0, 0x7F)),
                Map.entry("blank", ByteSet.of('\t', ' ')),
                Map.entry("cntrl", cntrl),
                Map.entry("digit", ByteSet.range('0', '9')),
                Map.entry("graph", ByteSet.range('!', '~')),
                Map.entry("lower", ByteSet.range('a', 'z')),
                Map.entry("print", ByteSet.range(' ', '~')),
                Map.entry("punct", punct),
                Map.entry("space", ByteSet.of('\t', '\n', 0x0B, '\f', '\r', ' ')),
                Map.entry("upper", ByteSet.range('A', 'Z')),
                Map.entry("word", word()),
                Map.entry("xdigit", xdigit));
    }
}
