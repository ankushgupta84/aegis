package io.aegis.waf;

import io.aegis.rules.Transform;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * The four Suricata buffer transforms, applied to strings that hold one byte per char (a
 * {@code ParsedRequest} refuses any other text). Each returns its input unchanged when there is
 * nothing to do, so the common case allocates nothing.
 *
 * <p>Work is done on a {@code byte[]} copy, not a {@code StringBuilder}: a Latin-1 string converts
 * to and from bytes with one array copy, and a plain loop over bytes is several times faster than
 * appending one char at a time. On a 64 KB form body that was most of the cost of building views.
 */
final class ViewTransforms {

    private ViewTransforms() {
    }

    static String apply(String text, List<Transform> transforms) {
        String result = text;
        for (Transform transform : transforms) {
            result = switch (transform) {
                case URL_DECODE -> urlDecode(result);
                case TO_LOWERCASE -> toLowercase(result);
                case COMPRESS_WHITESPACE -> compressWhitespace(result);
                case STRIP_WHITESPACE -> stripWhitespace(result);
            };
        }
        return result;
    }

    /** Percent-decodes once, so {@code %2541} becomes {@code %41}. A malformed escape stays as written. */
    private static String urlDecode(String text) {
        if (text.indexOf('%') < 0 && text.indexOf('+') < 0) {
            return text;
        }
        byte[] in = bytes(text);
        byte[] out = new byte[in.length];
        int length = 0;
        for (int i = 0; i < in.length; i++) {
            byte b = in[i];
            if (b == '+') {
                out[length++] = ' ';
            } else if (b == '%' && i + 2 < in.length && isEscapeAt(in, i)) {
                out[length++] = (byte) (hexValue(in[i + 1]) * 16 + hexValue(in[i + 2]));
                i += 2;
            } else {
                out[length++] = b;
            }
        }
        return string(out, length);
    }

    private static boolean isEscapeAt(byte[] text, int percent) {
        return hexValue(text[percent + 1]) >= 0 && hexValue(text[percent + 2]) >= 0;
    }

    private static int hexValue(byte b) {
        if (b >= '0' && b <= '9') {
            return b - '0';
        }
        int lower = b | 0x20;
        return lower >= 'a' && lower <= 'f' ? lower - 'a' + 10 : -1;
    }

    /** Folds A–Z only, as Suricata's {@code to_lowercase} does; see {@link Ascii}. */
    private static String toLowercase(String text) {
        int first = 0;
        while (first < text.length() && !isUpper(text.charAt(first))) {
            first++;
        }
        if (first == text.length()) {
            return text;
        }
        byte[] folded = bytes(text);
        for (int i = first; i < folded.length; i++) {
            if (isUpper(folded[i])) {
                folded[i] += 'a' - 'A';
            }
        }
        return string(folded, folded.length);
    }

    private static boolean isUpper(int c) {
        return c >= 'A' && c <= 'Z';
    }

    private static String compressWhitespace(String text) {
        if (!needsCompressing(text)) {
            return text;
        }
        byte[] in = bytes(text);
        byte[] out = new byte[in.length];
        int length = 0;
        boolean inRun = false;
        for (byte b : in) {
            if (!isWhitespace(b)) {
                out[length++] = b;
                inRun = false;
            } else if (!inRun) {
                out[length++] = ' ';
                inRun = true;
            }
        }
        return string(out, length);
    }

    private static String stripWhitespace(String text) {
        int first = firstWhitespace(text);
        if (first < 0) {
            return text;
        }
        byte[] in = bytes(text);
        byte[] out = new byte[in.length];
        System.arraycopy(in, 0, out, 0, first);
        int length = first;
        for (int i = first + 1; i < in.length; i++) {
            if (!isWhitespace(in[i])) {
                out[length++] = in[i];
            }
        }
        return string(out, length);
    }

    private static int firstWhitespace(String text) {
        for (int i = 0; i < text.length(); i++) {
            if (isWhitespace(text.charAt(i))) {
                return i;
            }
        }
        return -1;
    }

    /** True when the text holds a whitespace char other than a lone space, the only form compressing keeps. */
    private static boolean needsCompressing(String text) {
        boolean previousWasWhitespace = false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            boolean whitespace = isWhitespace(c);
            if (whitespace && (c != ' ' || previousWasWhitespace)) {
                return true;
            }
            previousWasWhitespace = whitespace;
        }
        return false;
    }

    /** Space, tab, newline, vertical tab, form feed, carriage return: C's {@code isspace}. */
    private static boolean isWhitespace(int c) {
        return c == ' ' || (c >= '\t' && c <= '\r');
    }

    private static byte[] bytes(String text) {
        return text.getBytes(StandardCharsets.ISO_8859_1);
    }

    private static String string(byte[] bytes, int length) {
        return new String(bytes, 0, length, StandardCharsets.ISO_8859_1);
    }
}
