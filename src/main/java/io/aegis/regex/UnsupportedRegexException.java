package io.aegis.regex;

/**
 * The expression uses a form the automaton does not handle. Not an error in the rule: the regex
 * still runs, on RE2/J alone.
 */
final class UnsupportedRegexException extends RuntimeException {

    UnsupportedRegexException(String message) {
        super(message, null, false, false);
    }
}
