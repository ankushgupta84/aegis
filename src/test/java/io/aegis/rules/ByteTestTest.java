package io.aegis.rules;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.aegis.rules.ByteTest.Operator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class ByteTestTest {

    private static boolean holds(String test, String view) {
        return ByteTest.parse(test).holds(view, 0);
    }

    @Test
    void parsesEveryPartAndOption() {
        assertThat(ByteTest.parse(" 4 , != , 0x10 , -2 , relative , little , bitmask 0xF0 ")).isEqualTo(
                new ByteTest(4, Operator.EQUAL, true, 16, -2, true, true, false, 0, 0xF0));
        assertThat(ByteTest.parse("3,>=,100,0,string,dec").base()).isEqualTo(10);
        assertThat(ByteTest.parse("2,!,5,0").operator()).as("a bare ! is !=").isEqualTo(Operator.EQUAL);
        assertThat(ByteTest.parse("2,^,5,0").operator()).isEqualTo(Operator.XOR);
    }

    @ParameterizedTest
    @ValueSource(strings = {"4,=,1", "4,==,1,0", "4,=,len,0", "len,=,1,0", "4,=,1,off", "9,=,1,0", "24,=,1,0,string",
        "0,=,1,0", "4,=,1,0,dec", "4,=,1,0,dce", "4,=,1,0,sideways", "4,=,1,-1", "4,=,1x,0", "4,=,-1,0",
        "4,=,1,0,bitmask 0x1FFFFFFFF", "4,=,1,0,Relative"})
    void refusesWhatSuricataRefusesAndWhatAegisCannotApply(String text) {
        assertThatThrownBy(() -> ByteTest.parse(text)).isInstanceOf(IllegalArgumentException.class);
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "3,=,123,0,string,dec    | 123       | true",
        "3,=,12,0,string,dec     | 12x       | true",   // stops at the first non-digit
        "4,=,12,0,string,dec     | ' 12x'    | true",   // leading space skipped
        "3,=,0,0,string,dec      | abc       | false",  // no digits: a failed read
        "3,!=,0,0,string,dec     | abc       | false",  // and negation cannot rescue it
        "4,=,31,0,string         | 0x1f      | true",   // base detected: hex
        "3,=,15,0,string         | 017       | true",   // base detected: octal
        "3,=,17,0,string,dec     | 017       | true",
        "2,=,31,0,string,hex     | 1f        | true",
        "4,=,31,0,string,hex     | 0x1f      | true",
        "2,=,1,2,string,dec      | ab1       | false",  // one char left, two asked for
        "2,!=,1,2,string,dec     | ab1       | false"})
    void stringModeReadsAsStrtoullDoes(String test, String view, boolean expected) {
        assertThat(holds(test, view)).isEqualTo(expected);
    }

    @Test
    void binaryModeIsBigEndianUnlessLittleIsNamed() {
        String bytes = "\u0001\u0002";
        assertThat(holds("2,=,258,0", bytes)).isTrue();
        assertThat(holds("2,=,513,0,little", bytes)).isTrue();
        assertThat(holds("2,=,258,0,little,big", bytes)).isTrue();
        assertThat(holds("1,=,255,0", "ÿ")).as("a byte reads unsigned").isTrue();
    }

    @Test
    void numbersCompareUnsigned() {
        String max = "ÿ".repeat(8);
        assertThat(holds("8,>,1,0", max)).isTrue();
        assertThat(holds("8,=,0xFFFFFFFFFFFFFFFF,0", max)).isTrue();
        assertThat(holds("20,=,1,0,string,dec", "18446744073709551616")).as("overflow is a failed read").isFalse();
        assertThat(holds("2,=,0xFFFFFFFFFFFFFFFF,0,string,dec", "-1")).as("a minus sign wraps").isTrue();
    }

    @Test
    void theBitmaskShiftsTheValueReadButNotTheOperand() {
        assertThat(holds("1,=,3,0,bitmask 0x30", "5")).isTrue();
        assertThat(holds("1,=,0,0,bitmask 0x30", "\u0005")).isTrue();
    }

    @Test
    void andAndXorTestBits() {
        assertThat(holds("1,&,4,0", "\u0006")).isTrue();
        assertThat(holds("1,&,8,0", "\u0006")).isFalse();
        assertThat(holds("1,^,6,0", "\u0006")).as("^ holds when the values differ").isFalse();
        assertThat(holds("1,^,7,0", "\u0006")).isTrue();
    }

    @Test
    void relativeOffsetsCountFromThePreviousMatchAndMayBeNegative() {
        ByteTest test = ByteTest.parse("2,=,42,-2,relative,string,dec");
        assertThat(test.holds("x42=", 3)).isTrue();
        assertThat(test.holds("x42=", 1)).as("before the buffer start").isFalse();
        assertThat(ByteTest.parse("1,=,0,0,relative").holds("ab", 2)).as("nothing after the match").isFalse();
        assertThat(ByteTest.parse("1,=,0,0").holds("", 0)).as("an empty buffer").isFalse();
    }
}
