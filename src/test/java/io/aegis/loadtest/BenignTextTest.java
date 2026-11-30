package io.aegis.loadtest;

import static org.assertj.core.api.Assertions.assertThat;

import io.aegis.http.ParsedRequest;
import io.aegis.rules.SuricataRuleParser;
import io.aegis.waf.RuleEngine;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class BenignTextTest {

    @Test
    void isTheRequestedLengthAndTheSameForTheSameSeed() {
        assertThat(BenignText.generate(10_000, 3)).hasSize(10_000).isEqualTo(BenignText.generate(10_000, 3));
        assertThat(BenignText.generate(10_000, 3)).isNotEqualTo(BenignText.generate(10_000, 4));
    }

    @Test
    void looksLikeAFormBody() {
        String text = new String(BenignText.generate(2_000, 1), StandardCharsets.US_ASCII);

        assertThat(text).matches("[a-z0-9=&+]+").contains("=").contains("&");
    }

    @Test
    void noCoreRuleMatchesIt() throws Exception {
        RuleEngine engine = RuleEngine.compile(List.of(
                SuricataRuleParser.parseFile("aegis-core", Path.of("config/rules/aegis-core.rules"))));
        for (long seed = 1; seed <= 20; seed++) {
            byte[] body = BenignText.generate(64 * 1024, seed);
            ParsedRequest request = ParsedRequest.of("POST", "/index.html", "HTTP/1.1",
                    List.of(Map.entry("Host", "localhost"), Map.entry("Content-Type", "application/x-www-form-urlencoded")),
                    body, 128 * 1024);

            assertThat(engine.match(request, index -> true, Long.MAX_VALUE, () -> 0L).matchedRuleIndexes())
                    .as("seed %d", seed).isEmpty();
        }
    }
}
