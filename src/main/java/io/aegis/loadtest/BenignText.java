package io.aegis.loadtest;

import java.nio.charset.StandardCharsets;
import java.util.Random;

/**
 * Form-encoded text that looks like ordinary application traffic: field names, words, numbers,
 * {@code &} and {@code =}. A body of one repeated byte exercises only the prefilter; text like this
 * also makes rules with {@code =}, a space or a digit as their fast pattern into candidates, so
 * their regular expressions run, as they would on real traffic.
 *
 * <p>The vocabulary avoids words that web-attack rules look for (SQL keywords, {@code and},
 * {@code or}, script, shell and path names), so the text stays benign.
 */
final class BenignText {

    private static final String[] FIELDS = {
        "name", "email", "city", "country", "comment", "quantity", "price", "item", "color",
        "size", "page", "note", "phone", "street", "title", "message", "rating", "currency"};
    private static final String[] WORDS = {
        "blue", "green", "large", "small", "coffee", "table", "garden", "river", "morning",
        "evening", "paper", "window", "music", "travel", "yellow", "summer", "winter", "basket",
        "ticket", "pencil", "orange", "lemon", "village", "harbor", "meadow", "cotton", "silver"};

    private BenignText() {
    }

    /** {@code length} bytes of form-encoded text, the same for the same seed. */
    static byte[] generate(int length, long seed) {
        Random random = new Random(seed);
        StringBuilder text = new StringBuilder(length + 64);
        while (text.length() < length) {
            if (!text.isEmpty()) {
                text.append('&');
            }
            text.append(FIELDS[random.nextInt(FIELDS.length)]).append('=');
            if (random.nextInt(3) == 0) {
                text.append(random.nextInt(100_000));
            } else {
                int words = 1 + random.nextInt(12);
                for (int i = 0; i < words; i++) {
                    if (i > 0) {
                        text.append('+');
                    }
                    text.append(WORDS[random.nextInt(WORDS.length)]);
                }
            }
        }
        text.setLength(length);
        return text.toString().getBytes(StandardCharsets.US_ASCII);
    }
}
