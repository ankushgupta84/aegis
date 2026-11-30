package io.aegis.regex;

import static org.assertj.core.api.Assertions.assertThat;

import com.google.re2j.Pattern;
import io.aegis.regex.LazyDfa.Answer;
import java.nio.CharBuffer;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * The DFA must agree with RE2/J on every text: RE2/J is the reference the rules were validated
 * against. Each regex is run over thousands of random texts built from the chars that matter to
 * it, plus the chars assertions and case folding care about.
 */
class LazyDfaDifferentialTest {

    private static final String EDGE_CHARS = "\n \tazAZ_09-=&'\"éÉ\u00ff\u00b5.";

    static List<String> regexes() {
        return List.of(
                // literals, classes, dot
                "abc", "a.c", "(?s)a.c", "[a-c]x", "[^a-c]x", "[]a]", "[a-]", "[-a]", "[^\\n]+",
                "\\d+", "\\D", "\\s\\S", "\\w+\\W", "[\\d\\s]", "[^\\w]", "[[:alpha:]]+", "[[:^digit:]]",
                "[[:space:]]", "[[:punct:]]{2}", "\\x41", "\\x{42}", "\\101", "\\0", "\\Q.*\\E", "a\\.b", "\\/\\-",
                // anchors
                "^a", "a$", "^$", "^", "$", "(?m)^a", "(?m)a$", "(?m)^$", "\\Aa", "a\\z", "(?m)^a$", "a|^b",
                "x^", "$x", "(?m)a$\\n^b", "(?m)$^",
                // word boundaries
                "\\ba", "a\\b", "\\bab\\b", "\\Ba", "a\\B", "\\b", "\\B", "\\b\\B", "=\\b",
                // repeats
                "a*", "a+b", "a?b", "a{2}", "a{2,}", "a{1,3}b", "(ab){2,3}", "(a|b){0,2}c", "a{0}b", "x{1,50}=",
                "(a*)*b", "(a|)+b", "(?:a?)*$", "a*?b", "a+?$", "a??", "(ab|a)(bc|c)",
                // alternation and groups
                "a|b|c", "(a|bc)d", "(?:x|y)+z", "(?P<n>a)b", "(?<n>a)b", "()", "(|a)b", "a||b",
                // case folding
                "(?i)abc", "(?i)[a-c]", "(?i)é", "(?i)É", "(?i)[^a]", "(?i)\\xff", "(?i)\\xb5", "(?i:a)b",
                "a(?i)b", "(?i)a(?-i)b", "(?i)[[:lower:]]", "(?i)[[:^upper:]]",
                // shapes from real rules
                "(?:^|&)[^=&]{1,5}=\\s*['\"]?-?\\d+['\"]?\\s+(?:and|or)\\s+\\d+",
                "['\"]\\)*\\s*(?:or|and)\\s*\\(*\\s*(?:['\"][^'\"]{0,3}['\"]?|\\w+)\\s*=",
                "(?i)<script[^>]*>", "\\.\\./", "^[a-z]+=[0-9]+$", "(?m)^x-[a-z]+:\\s");
    }

    @ParameterizedTest
    @MethodSource("regexes")
    void agreesWithRe2jOnRandomTexts(String regex) {
        LazyDfa dfa = LazyDfa.compile(regex, false, false, false).orElseThrow();
        Pattern pattern = Pattern.compile(regex);
        Random random = new Random(regex.hashCode());
        String alphabet = alphabet(regex);
        for (int i = 0; i < 3_000; i++) {
            String text = randomText(random, alphabet, random.nextInt(24));
            assertAgrees(dfa, pattern, text, 0, regex);
            if (!text.isEmpty()) {
                assertAgrees(dfa, pattern, text, random.nextInt(text.length() + 1), regex);
            }
        }
    }

    @ParameterizedTest
    @MethodSource("regexes")
    void agreesWithRe2jUnderEachFlag(String regex) {
        for (int flags = 1; flags < 8; flags++) {
            boolean ignoreCase = (flags & 1) != 0;
            boolean dotAll = (flags & 2) != 0;
            boolean multiline = (flags & 4) != 0;
            LazyDfa dfa = LazyDfa.compile(regex, ignoreCase, dotAll, multiline).orElseThrow();
            Pattern pattern = Pattern.compile(regex, (ignoreCase ? Pattern.CASE_INSENSITIVE : 0)
                    | (dotAll ? Pattern.DOTALL : 0) | (multiline ? Pattern.MULTILINE : 0));
            Random random = new Random(regex.hashCode() * 31L + flags);
            String alphabet = alphabet(regex);
            for (int i = 0; i < 500; i++) {
                assertAgrees(dfa, pattern, randomText(random, alphabet, random.nextInt(16)), 0, regex + " flags " + flags);
            }
        }
    }

    @Test
    void caseFoldingAgreesForEveryByte() {
        for (int b = 0; b < 256; b++) {
            String regex = "\\x{%x}".formatted(b);
            LazyDfa dfa = LazyDfa.compile(regex, true, false, false).orElseThrow();
            Pattern pattern = Pattern.compile(regex, Pattern.CASE_INSENSITIVE);
            for (int t = 0; t < 256; t++) {
                assertAgrees(dfa, pattern, String.valueOf((char) t), 0, regex + " on " + t);
            }
        }
    }

    @Test
    void manyThreadsSharingOneDfaAgreeWithRe2j() throws Exception {
        String regex = "(?:^|&)[^=&]{1,8}=\\s*-?\\d+\\s+(?:and|or)\\s+\\d+";
        LazyDfa dfa = LazyDfa.compile(regex, true, false, false).orElseThrow();
        Pattern pattern = Pattern.compile(regex, Pattern.CASE_INSENSITIVE);
        try (var pool = Executors.newFixedThreadPool(8)) {
            List<Future<Integer>> results = new ArrayList<>();
            for (int thread = 0; thread < 8; thread++) {
                long seed = thread;
                results.add(pool.submit((Callable<Integer>) () -> {
                    Random random = new Random(seed);
                    for (int i = 0; i < 5_000; i++) {
                        assertAgrees(dfa, pattern, randomText(random, "a=1 &andor2\n", random.nextInt(40)), 0, regex);
                    }
                    return 0;
                }));
            }
            for (Future<Integer> result : results) {
                result.get();
            }
        }
    }

    @Test
    void aRegexThatNeedsTooManyStatesAnswersUnknownNeverWrong() {
        // The DFA for "an a twelve bytes before the end" needs 2^13 states.
        String regex = "a[ab]{12}$";
        LazyDfa dfa = LazyDfa.compile(regex, false, false, false).orElseThrow();
        Pattern pattern = Pattern.compile(regex);
        Random random = new Random(7);
        int unknown = 0;
        for (int i = 0; i < 2_000; i++) {
            String text = randomText(random, "ab", 200);
            Answer answer = dfa.search(text, 0);
            if (answer == Answer.UNKNOWN) {
                unknown++;
            } else {
                assertThat(answer == Answer.MATCH).as(text).isEqualTo(pattern.matcher(text).find());
            }
        }
        assertThat(unknown).isPositive();
        assertThat(dfa.stateCount()).isLessThanOrEqualTo(LazyDfa.MAX_STATES + 8);
    }

    @Test
    void formsOutsideTheSubsetAreDeclined() {
        assertThat(LazyDfa.compile("\\pL", false, false, false)).isEmpty();
        assertThat(LazyDfa.compile("\\p{Greek}", false, false, false)).isEmpty();
        assertThat(LazyDfa.compile("\u0100", false, false, false)).isEmpty();
        assertThat(LazyDfa.compile("[a-\u0100]", false, false, false)).isEmpty();
        assertThat(LazyDfa.compile("\\C", false, false, false)).isEmpty();
    }

    @Test
    void aCharAboveByteRangeInTheTextAnswersUnknown() {
        LazyDfa dfa = LazyDfa.compile("x", false, false, false).orElseThrow();

        assertThat(dfa.search("a\u0100x", 0)).isEqualTo(Answer.UNKNOWN);
    }

    private static void assertAgrees(LazyDfa dfa, Pattern pattern, String text, int from, String label) {
        boolean expected = pattern.matcher(CharBuffer.wrap(text, from, text.length())).find();
        Answer answer = dfa.search(text, from);
        assertThat(answer).as("%s on %s from %d", label, printable(text), from)
                .isEqualTo(expected ? Answer.MATCH : Answer.NO_MATCH);
    }

    private static String alphabet(String regex) {
        Set<Character> chars = new LinkedHashSet<>();
        for (char c : (regex + EDGE_CHARS).toCharArray()) {
            if (c <= 0xFF) {
                chars.add(c);
            }
        }
        StringBuilder alphabet = new StringBuilder();
        chars.forEach(alphabet::append);
        return alphabet.toString();
    }

    private static String randomText(Random random, String alphabet, int length) {
        StringBuilder text = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            text.append(alphabet.charAt(random.nextInt(alphabet.length())));
        }
        return text.toString();
    }

    private static String printable(String text) {
        return text.replace("\n", "\\n").replace("\t", "\\t");
    }
}
