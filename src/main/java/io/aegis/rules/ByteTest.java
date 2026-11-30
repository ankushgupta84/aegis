package io.aegis.rules;

import java.util.Locale;

/**
 * Suricata's {@code byte_test}: read a number from the buffer and compare it.
 *
 * <p>Syntax: {@code byte_test:nbytes,[!]op,value,offset[,relative][,big|little][,string]
 * [,dec|hex|oct][,bitmask M]}. Every rule follows Suricata 7's code ({@code detect-bytetest.c},
 * {@code util-byte.c}), including where it surprises:
 * <ul>
 *   <li>{@code string} reads up to {@code nbytes} chars the way C's {@code strtoull} does: leading
 *       whitespace and a sign are skipped, parsing stops at the first char that is not a digit,
 *       and with no base named the base is detected ({@code 0x} hex, a leading {@code 0} octal).
 *   <li>{@code ^} holds when the value read differs from the operand ({@code val ^ value != 0}).
 *   <li>A read that fails (too few bytes, no digits, overflow) is a non-match even when the
 *       operator is negated.
 *   <li>A bitmask is applied, then the result is shifted right by the mask's trailing zero bits;
 *       the operand is not shifted.
 * </ul>
 * Numbers compare unsigned, as Suricata's {@code uint64_t} values do.
 *
 * @param bitmask 0 when there is none
 * @param base    for {@code string}: 8, 10, 16, or 0 to detect it
 * @param offset  where to read, from the buffer start or, if relative, from the previous match's
 *                end; may be negative when relative
 */
public record ByteTest(int nbytes, Operator operator, boolean negated, long value, int offset, boolean relative,
        boolean littleEndian, boolean string, int base, long bitmask) {

    public enum Operator { EQUAL, LESS, GREATER, LESS_OR_EQUAL, GREATER_OR_EQUAL, AND, XOR }

    /** True when the test holds for {@code view}, whose previous match ended at {@code end}. */
    public boolean holds(CharSequence view, int end) {
        int length = view.length();
        if (length == 0) {
            return false;
        }
        long start = relative ? (long) end + offset : offset;
        long available = length - start;
        if (start < 0 || available <= 0 || nbytes > available) {
            return false;
        }
        Long read = string ? readString(view, (int) start) : readBinary(view, (int) start);
        if (read == null) {
            return false;
        }
        long number = read;
        if (bitmask != 0) {
            number &= bitmask;
            if (number != 0) {
                number >>>= Long.numberOfTrailingZeros(bitmask);
            }
        }
        boolean match = switch (operator) {
            case EQUAL -> number == value;
            case LESS -> Long.compareUnsigned(number, value) < 0;
            case GREATER -> Long.compareUnsigned(number, value) > 0;
            case LESS_OR_EQUAL -> Long.compareUnsigned(number, value) <= 0;
            case GREATER_OR_EQUAL -> Long.compareUnsigned(number, value) >= 0;
            case AND -> (number & value) != 0;
            case XOR -> (number ^ value) != 0;
        };
        return match != negated;
    }

    private Long readBinary(CharSequence view, int start) {
        long number = 0;
        for (int i = 0; i < nbytes; i++) {
            int b = view.charAt(littleEndian ? start + nbytes - 1 - i : start + i) & 0xFF;
            number = number << 8 | b;
        }
        return number;
    }

    /** C's {@code strtoull} over {@code nbytes} chars; null where Suricata's read fails. */
    private Long readString(CharSequence view, int start) {
        Parsed parsed = strtoull(view.subSequence(start, start + nbytes), base);
        return parsed == null ? null : parsed.value;
    }

    /** What {@code strtoull} read: the value, and the index just past the last char it used. */
    record Parsed(long value, int end) {
    }

    /** C's {@code strtoull}; null when it reads no digit or overflows, the cases Suricata treats as a failed read. */
    static Parsed strtoull(CharSequence text, int base) {
        int i = 0;
        int n = text.length();
        while (i < n && isCSpace(text.charAt(i))) {
            i++;
        }
        boolean minus = false;
        if (i < n && (text.charAt(i) == '+' || text.charAt(i) == '-')) {
            minus = text.charAt(i) == '-';
            i++;
        }
        int radix = base;
        boolean hexPrefix = i + 2 < n && text.charAt(i) == '0' && (text.charAt(i + 1) | 0x20) == 'x'
                && digit(text.charAt(i + 2), 16) >= 0;
        if ((radix == 0 || radix == 16) && hexPrefix) {
            radix = 16;
            i += 2;
        } else if (radix == 0) {
            radix = i < n && text.charAt(i) == '0' ? 8 : 10;
        }
        long number = 0;
        int digits = 0;
        for (; i < n; i++) {
            char c = text.charAt(i);
            int digit = digit(c, radix);
            if (digit < 0) {
                break;
            }
            long shifted = number * radix;
            if (Long.compareUnsigned(Long.divideUnsigned(shifted, radix), number) != 0
                    || Long.compareUnsigned(shifted + digit, shifted) < 0) {
                return null; // ERANGE
            }
            number = shifted + digit;
            digits++;
        }
        if (digits == 0) {
            return null;
        }
        return new Parsed(minus ? -number : number, i);
    }

    private static int digit(char c, int radix) {
        return c < 0x80 ? Character.digit(c, radix) : -1;
    }

    private static boolean isCSpace(char c) {
        return c == ' ' || (c >= '\t' && c <= '\r');
    }

    /**
     * Parses the value of a {@code byte_test} option.
     *
     * @throws IllegalArgumentException with the reason, when Suricata would reject the text or it
     *         names a {@code byte_extract} variable or a DCE/RPC option, which Aegis does not support
     */
    public static ByteTest parse(String text) {
        String[] parts = text.split(",", -1);
        if (parts.length < 4) {
            throw new IllegalArgumentException("needs nbytes, operator, value and offset");
        }
        for (int i = 0; i < parts.length; i++) {
            parts[i] = parts[i].strip();
        }
        if (!parts[0].chars().allMatch(Character::isDigit) || parts[0].isEmpty() || parts[0].length() > 9) {
            throw variableOr("nbytes", parts[0]);
        }
        int nbytes = Integer.parseInt(parts[0]);

        String op = parts[1];
        boolean negated = op.startsWith("!");
        if (negated) {
            op = op.substring(1).strip();
        }
        Operator operator = switch (op) {
            case "=" -> Operator.EQUAL;
            case "" -> {
                if (!negated) {
                    throw new IllegalArgumentException("operator missing");
                }
                yield Operator.EQUAL; // a bare "!" means !=
            }
            case "<" -> Operator.LESS;
            case ">" -> Operator.GREATER;
            case "<=" -> Operator.LESS_OR_EQUAL;
            case ">=" -> Operator.GREATER_OR_EQUAL;
            case "&" -> Operator.AND;
            case "^" -> Operator.XOR;
            default -> throw new IllegalArgumentException("operator '" + parts[1] + "' is not one Suricata accepts");
        };
        long value = number("value", parts[2]);
        long offsetValue = signedNumber(parts[3]);

        boolean relative = false;
        boolean little = false;
        boolean string = false;
        int base = 0;
        long bitmask = 0;
        for (int i = 4; i < parts.length; i++) {
            String option = parts[i];
            String lower = option.toLowerCase(Locale.ROOT);
            if (option.equals("relative")) {
                relative = true;
            } else if (lower.equals("big")) {
                little = false;
            } else if (lower.equals("little")) {
                little = true;
            } else if (lower.equals("string")) {
                string = true;
            } else if (lower.equals("dec") || lower.equals("hex") || lower.equals("oct")) {
                base = switch (lower) {
                    case "dec" -> 10;
                    case "hex" -> 16;
                    default -> 8;
                };
            } else if (lower.startsWith("bitmask")) {
                bitmask = number("bitmask", option.substring("bitmask".length()).strip());
                if (Long.compareUnsigned(bitmask, 0xFFFF_FFFFL) > 0) {
                    throw new IllegalArgumentException("bitmask " + option + " exceeds 32 bits");
                }
            } else if (lower.equals("dce")) {
                throw new IllegalArgumentException("'dce' applies to DCE/RPC, which Aegis does not inspect");
            } else {
                throw new IllegalArgumentException("unknown option '" + option + "'");
            }
        }
        if (base != 0 && !string) {
            throw new IllegalArgumentException("a base needs 'string'");
        }
        if (nbytes == 0 || nbytes > (string ? 23 : 8)) {
            throw new IllegalArgumentException("nbytes " + nbytes + " is outside 1 to " + (string ? 23 : 8));
        }
        if (!relative && offsetValue < 0) {
            throw new IllegalArgumentException("a negative offset needs 'relative'");
        }
        return new ByteTest(nbytes, operator, negated, value, (int) offsetValue, relative, little, string, base, bitmask);
    }

    /** An unsigned number in C's base-0 syntax, the whole text. */
    private static long number(String what, String text) {
        if (!text.isEmpty() && Character.isLetter(text.charAt(0))) {
            throw variableOr(what, text);
        }
        Parsed parsed = text.startsWith("-") ? null : strtoull(text, 0);
        if (parsed == null || parsed.end != text.length()) {
            throw new IllegalArgumentException(what + " '" + text + "' is not a number");
        }
        return parsed.value;
    }

    private static long signedNumber(String text) {
        if (!text.isEmpty() && Character.isLetter(text.charAt(0))) {
            throw variableOr("offset", text);
        }
        boolean minus = text.startsWith("-");
        String magnitude = minus ? text.substring(1) : text;
        Parsed parsed = magnitude.startsWith("-") || magnitude.startsWith("+") ? null : strtoull(magnitude, 0);
        if (parsed == null || parsed.end != magnitude.length() || Long.compareUnsigned(parsed.value, Integer.MAX_VALUE) > 0) {
            throw new IllegalArgumentException("offset '" + text + "' is not a 32-bit number");
        }
        return minus ? -parsed.value : parsed.value;
    }

    private static IllegalArgumentException variableOr(String what, String text) {
        if (!text.isEmpty() && Character.isLetter(text.charAt(0))) {
            return new IllegalArgumentException(what + " '" + text + "' is a byte_extract variable, which Aegis does not support");
        }
        return new IllegalArgumentException(what + " '" + text + "' is not a number");
    }
}
