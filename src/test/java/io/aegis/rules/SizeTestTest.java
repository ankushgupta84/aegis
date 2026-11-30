package io.aegis.rules;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.aegis.rules.SizeTest.Mode;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class SizeTestTest {

    private static final long MAX = 65_535;

    /** The sizes from 0 to 12 for which {@code text} holds, as a compact string. */
    private static String holdsFor(String text) {
        SizeTest test = SizeTest.parse(text, MAX);
        return IntStream.rangeClosed(0, 12).filter(test::holds).boxed().map(String::valueOf)
                .reduce((a, b) -> a + " " + b).orElse("");
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "5        | 5",
        "=5       | 5",
        "!5       | 0 1 2 3 4 6 7 8 9 10 11 12",
        "!=5      | 0 1 2 3 4 6 7 8 9 10 11 12",
        "<3       | 0 1 2",
        "<=3      | 0 1 2 3",
        ">10      | 11 12",
        ">=10     | 10 11 12",
        "5<>10    | 6 7 8 9",
        "5-10     | 6 7 8 9",
        "' 5 <> 10 ' | 6 7 8 9",
        "' > 10'  | 11 12",
        "' < 3  ' | 0 1 2"})
    void eachFormHoldsForExactlyTheSizesSuricataMatches(String text, String sizes) {
        assertThat(holdsFor(text)).isEqualTo(sizes);
    }

    @Test
    void rangesAreExclusiveAsSuricatasCodeRunsThemNotInclusiveAsItsManualSays() {
        SizeTest range = SizeTest.parse("8<>20", MAX);
        assertThat(range.holds(8)).isFalse();
        assertThat(range.holds(9)).isTrue();
        assertThat(range.holds(19)).isTrue();
        assertThat(range.holds(20)).isFalse();
        assertThat(range).isEqualTo(new SizeTest(Mode.BETWEEN, 8, 20));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "abc", "0x10", "-5", "5.0", "<", "<>", "5<>", "<>5", "5<>6", "7<>6", "5-6",
        "<0", ">=0", ">65535", "<=65535", "65536", "99999999999999999999", "=<5", "5,raw", "\t5"})
    void anInvalidOrVacuousTestIsRefused(String text) {
        assertThatThrownBy(() -> SizeTest.parse(text, MAX)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void theMaximumItselfIsAllowedWhereTheTestCanStillFail() {
        assertThat(SizeTest.parse("65535", MAX).holds(65_535)).isTrue();
        assertThat(SizeTest.parse("<65535", MAX).holds(65_534)).isTrue();
        assertThat(SizeTest.parse(">0", MAX).holds(0)).isFalse();
    }
}
