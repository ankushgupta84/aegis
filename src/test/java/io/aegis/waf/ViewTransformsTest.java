package io.aegis.waf;

import static io.aegis.rules.Transform.COMPRESS_WHITESPACE;
import static io.aegis.rules.Transform.STRIP_WHITESPACE;
import static io.aegis.rules.Transform.TO_LOWERCASE;
import static io.aegis.rules.Transform.URL_DECODE;
import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;

class ViewTransformsTest {

    @Test
    void urlDecodeTurnsPercentEscapesIntoBytesAndPlusIntoSpace() {
        assertThat(ViewTransforms.apply("a%20b+c%41", List.of(URL_DECODE))).isEqualTo("a b cA");
    }

    @Test
    void urlDecodeDecodesOnlyOnce() {
        assertThat(ViewTransforms.apply("%2541", List.of(URL_DECODE))).isEqualTo("%41");
    }

    @Test
    void urlDecodeKeepsInvalidSequences() {
        assertThat(ViewTransforms.apply("%zz%4%", List.of(URL_DECODE))).isEqualTo("%zz%4%");
    }

    @Test
    void urlDecodeDecodesAnEscapeAtTheVeryEnd() {
        assertThat(ViewTransforms.apply("x%7e", List.of(URL_DECODE))).isEqualTo("x~");
    }

    @Test
    void urlDecodeYieldsHighBytesAsSingleChars() {
        assertThat(ViewTransforms.apply("%ff%00", List.of(URL_DECODE))).isEqualTo("ÿ\u0000");
    }

    @Test
    void toLowercaseFoldsAsciiOnly() {
        assertThat(ViewTransforms.apply("AbCÉ", List.of(TO_LOWERCASE))).isEqualTo("abcÉ");
    }

    @Test
    void compressWhitespaceCollapsesEachRunIntoOneSpace() {
        assertThat(ViewTransforms.apply("a \t\r\n b\nc", List.of(COMPRESS_WHITESPACE))).isEqualTo("a b c");
    }

    @Test
    void compressWhitespaceReplacesALoneNewlineWithASpace() {
        assertThat(ViewTransforms.apply("a\nb", List.of(COMPRESS_WHITESPACE))).isEqualTo("a b");
    }

    @Test
    void stripWhitespaceRemovesAllWhitespace() {
        assertThat(ViewTransforms.apply(" s e\tl\n", List.of(STRIP_WHITESPACE))).isEqualTo("sel");
    }

    @Test
    void transformsApplyInTheListedOrder() {
        assertThat(ViewTransforms.apply("%53 E", List.of(URL_DECODE, TO_LOWERCASE, STRIP_WHITESPACE))).isEqualTo("se");
    }

    @Test
    void anUntouchedTextIsReturnedAsIs() {
        String text = "plain";

        assertThat(ViewTransforms.apply(text, List.of(URL_DECODE, TO_LOWERCASE, STRIP_WHITESPACE))).isSameAs(text);
    }

    @Test
    void compressWhitespaceLeavesSingleSpacesAsTheyAre() {
        String text = "select * from users";
        assertThat(ViewTransforms.apply(text, List.of(COMPRESS_WHITESPACE))).isSameAs(text);
    }

    @Test
    void compressWhitespaceCollapsesTwoSpacesAndALoneTab() {
        assertThat(ViewTransforms.apply("a  b", List.of(COMPRESS_WHITESPACE))).isEqualTo("a b");
        assertThat(ViewTransforms.apply("a\tb", List.of(COMPRESS_WHITESPACE))).isEqualTo("a b");
        assertThat(ViewTransforms.apply("a ", List.of(COMPRESS_WHITESPACE))).isEqualTo("a ");
        assertThat(ViewTransforms.apply("a  ", List.of(COMPRESS_WHITESPACE))).isEqualTo("a ");
    }

    @Test
    void stripWhitespaceKeepsTheTextBeforeTheFirstWhitespace() {
        assertThat(ViewTransforms.apply("abc d", List.of(STRIP_WHITESPACE))).isEqualTo("abcd");
        assertThat(ViewTransforms.apply("abc\n", List.of(STRIP_WHITESPACE))).isEqualTo("abc");
    }

    @Test
    void textWithoutWhitespaceIsNotCopiedByEitherWhitespaceTransform() {
        String text = "a".repeat(65_536);
        assertThat(ViewTransforms.apply(text, List.of(COMPRESS_WHITESPACE))).isSameAs(text);
        assertThat(ViewTransforms.apply(text, List.of(STRIP_WHITESPACE))).isSameAs(text);
    }

    @Test
    void eachTransformAgreesWithACharByCharReferenceOnRandomBytes() {
        java.util.Random random = new java.util.Random(11);
        String alphabet = "%+ \t\n\r\u000b\u000caAzZ09fFgG\u00c9\u00ff\u0000";
        for (int n = 0; n < 20_000; n++) {
            StringBuilder text = new StringBuilder();
            int length = random.nextInt(12);
            for (int i = 0; i < length; i++) {
                text.append(random.nextBoolean() ? alphabet.charAt(random.nextInt(alphabet.length())) : (char) random.nextInt(256));
            }
            String input = text.toString();
            assertThat(ViewTransforms.apply(input, List.of(URL_DECODE))).as(input).isEqualTo(referenceUrlDecode(input));
            assertThat(ViewTransforms.apply(input, List.of(TO_LOWERCASE))).as(input).isEqualTo(referenceLower(input));
            assertThat(ViewTransforms.apply(input, List.of(STRIP_WHITESPACE))).as(input).isEqualTo(input.replaceAll("[ \\t\\n\\u000b\\f\\r]", ""));
            assertThat(ViewTransforms.apply(input, List.of(COMPRESS_WHITESPACE))).as(input).isEqualTo(input.replaceAll("[ \\t\\n\\u000b\\f\\r]+", " "));
        }
    }

    private static String referenceUrlDecode(String text) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '+') {
                out.append(' ');
            } else if (c == '%' && i + 2 < text.length() && hex(text.charAt(i + 1)) >= 0 && hex(text.charAt(i + 2)) >= 0) {
                out.append((char) (hex(text.charAt(i + 1)) * 16 + hex(text.charAt(i + 2))));
                i += 2;
            } else {
                out.append(c);
            }
        }
        return out.toString();
    }

    private static int hex(char c) {
        return Character.digit(c, 16) >= 0 && c < 128 ? Character.digit(c, 16) : -1;
    }

    private static String referenceLower(String text) {
        StringBuilder out = new StringBuilder();
        for (char c : text.toCharArray()) {
            out.append(c >= 'A' && c <= 'Z' ? (char) (c + 32) : c);
        }
        return out.toString();
    }
}
