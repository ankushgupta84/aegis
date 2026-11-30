package io.aegis.waf;

/**
 * ASCII-only case folding. Suricata's {@code nocase} folds A–Z and nothing else, whereas
 * {@link Character#toLowerCase(char)} would also fold Latin-1 letters such as {@code É}, which
 * here are just bytes of a request.
 */
final class Ascii {

    private Ascii() {
    }

    static char toLower(char c) {
        return c >= 'A' && c <= 'Z' ? (char) (c + ('a' - 'A')) : c;
    }
}
