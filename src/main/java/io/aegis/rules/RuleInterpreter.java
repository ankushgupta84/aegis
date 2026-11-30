package io.aegis.rules;

import io.aegis.http.RuleBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

/**
 * Reads the options of one rule in order and decides its {@link RuleStatus}.
 *
 * <p>Only keywords named here are supported; every other keyword makes the rule unsupported, so a
 * keyword added to Suricata later can never be silently ignored. The interpreter keeps reading
 * after the first problem because the status order puts "not applicable" ahead of "unsupported":
 * a DNS rule that uses an unknown keyword is still not applicable. The first problem found is the
 * one reported.
 */
final class RuleInterpreter {

    private static final Map<String, RuleBuffer> STICKY_BUFFERS = indexBuffers(RuleBuffer::stickyKeyword);
    private static final Map<String, RuleBuffer> LEGACY_MODIFIERS = indexBuffers(RuleBuffer::legacyModifier);
    private static final Map<String, Transform> TRANSFORMS = new HashMap<>();
    private static final Set<String> RESPONSE_BUFFERS = Set.of("http.stat_code", "http.stat_msg",
            "http.response_body", "http.response_line", "http.server", "http.location", "file.data", "file_data");
    private static final Set<String> RESPONSE_MODIFIERS = Set.of("http_stat_code", "http_stat_msg", "http_server_body");
    private static final Set<String> HARMLESS_FLOW = Set.of("to_server", "from_client", "established", "stateless",
            "only_stream", "no_stream");
    private static final Set<String> RESPONSE_FLOW = Set.of("to_client", "from_server");
    private static final Set<String> INSPECTED_PROTOCOLS = Set.of("http", "tcp");

    static {
        Arrays.stream(Transform.values()).forEach(t -> TRANSFORMS.put(t.keyword(), t));
    }

    private final RuleHeader header;
    private final List<RuleOption> options;
    private final String raw;
    private final RuleMetadata metadata = new RuleMetadata();
    private final List<Condition> conditions = new ArrayList<>();
    private final List<Transform> transforms = new ArrayList<>();
    private RuleBuffer stickyBuffer;
    private boolean stickyBufferUnknown;
    private ContentDraft pendingContent;
    private boolean readsRawPayload;
    private Rejection firstRejection;

    private RuleInterpreter(RuleHeader header, List<RuleOption> options, String raw) {
        this.header = header;
        this.options = options;
        this.raw = raw;
    }

    static ClassifiedRule classify(RuleHeader header, List<RuleOption> options, String raw) {
        return new RuleInterpreter(header, options, raw).classify();
    }

    private ClassifiedRule classify() {
        for (RuleOption option : options) {
            try {
                apply(option);
            } catch (Rejection rejection) {
                firstRejection = firstRejection == null ? rejection : firstRejection;
            }
        }
        flushContent();
        if (metadata.sid() == 0) {
            return skipped(RuleStatus.UNSUPPORTED, firstRejection != null ? firstRejection.getMessage()
                    : Rejection.syntax("rule has no sid").getMessage());
        }
        if (!INSPECTED_PROTOCOLS.contains(header.protocol())) {
            return skipped(RuleStatus.NOT_APPLICABLE,
                    "protocol '" + header.protocol() + "' carries traffic Aegis never sees");
        }
        if (readsRawPayload) {
            return skipped(RuleStatus.NOT_APPLICABLE, "matches raw TCP payload; Aegis inspects decoded HTTP");
        }
        if (firstRejection != null) {
            return skipped(RuleStatus.UNSUPPORTED, firstRejection.getMessage());
        }
        if (conditions.isEmpty()) {
            return skipped(RuleStatus.UNSUPPORTED, "no inspectable condition: the rule has no content, pcre, bsize or urilen");
        }
        return activeRule();
    }

    private ClassifiedRule activeRule() {
        try {
            int score = ScoreTable.defaultScore(metadata.classtype(), metadata.priority(), metadata.metadata());
            return ClassifiedRule.active(new SuricataRule(metadata.sid(), metadata.rev(), header.action(),
                    metadata.msg(), metadata.classtype(), score, metadata.metadata(), metadata.references(),
                    conditions, raw));
        } catch (Rejection rejection) {
            return skipped(RuleStatus.UNSUPPORTED, rejection.getMessage());
        }
    }

    private ClassifiedRule skipped(RuleStatus status, String reason) {
        return ClassifiedRule.skipped(metadata.sid(), metadata.rev(), status, reason, raw);
    }

    private void apply(RuleOption option) {
        if (metadata.accept(option)) {
            return;
        }
        switch (option.name()) {
            case "content" -> startContent(option);
            case "pcre" -> addPcre(option);
            case "nocase" -> contentFor(option).nocase();
            case "startswith" -> contentFor(option).startsWith();
            case "endswith" -> contentFor(option).endsWith();
            case "fast_pattern" -> contentFor(option).fastPattern();
            case "offset" -> contentFor(option).offset(number(option));
            case "depth" -> contentFor(option).depth(number(option));
            case "distance" -> contentFor(option).distance(number(option));
            case "within" -> contentFor(option).within(number(option));
            case "flow" -> checkFlow(option);
            case "bsize" -> addBufferSize(option);
            case "urilen" -> addUriLength(option);
            case "isdataat" -> addDataAt(option);
            case "byte_test" -> addByteTest(option);
            default -> applyBufferKeyword(option);
        }
    }

    private void applyBufferKeyword(RuleOption option) {
        String name = option.name();
        if (STICKY_BUFFERS.containsKey(name)) {
            flushContent();
            stickyBuffer = STICKY_BUFFERS.get(name);
            stickyBufferUnknown = false;
            transforms.clear();
        } else if (LEGACY_MODIFIERS.containsKey(name)) {
            contentFor(option).useBuffer(LEGACY_MODIFIERS.get(name));
        } else if (TRANSFORMS.containsKey(name)) {
            addTransform(TRANSFORMS.get(name));
        } else if (RESPONSE_MODIFIERS.contains(name)) {
            if (pendingContent != null) {
                pendingContent.markBufferUnknown();
            }
            throw Rejection.response("keyword '" + name + "'");
        } else if (RESPONSE_BUFFERS.contains(name)) {
            startUnknownBuffer();
            throw Rejection.response("keyword '" + name + "'");
        } else {
            // A keyword without a value may be a sticky buffer we do not know; what follows it is not raw payload.
            if (!option.hasValue()) {
                startUnknownBuffer();
            }
            throw Rejection.keyword(name);
        }
    }

    private void startUnknownBuffer() {
        flushContent();
        stickyBuffer = null;
        stickyBufferUnknown = true;
    }

    private void addTransform(Transform transform) {
        flushContent();
        if (stickyBuffer == null && !stickyBufferUnknown) {
            throw Rejection.syntax("'" + transform.keyword() + "' needs a buffer before it");
        }
        transforms.add(transform);
    }

    /** {@code bsize}: the length of the sticky buffer, after its transforms. */
    private void addBufferSize(RuleOption option) {
        if (stickyBuffer == null) {
            throw stickyBufferUnknown ? Rejection.because("'bsize' follows a buffer Aegis does not support")
                    : Rejection.syntax("'bsize' needs a sticky buffer before it");
        }
        if (stickyBuffer == RuleBuffer.HTTP_REQUEST_BODY) {
            // Rules see the body only up to the scan limit, so its length could be the limit's, not the body's.
            throw Rejection.because("'bsize' on http.request_body is not supported: rules see only the scanned prefix");
        }
        conditions.add(new SizeMatch(stickyBuffer, List.copyOf(transforms), sizeTest(option, Long.MAX_VALUE)));
    }

    /** {@code urilen:<test>[,norm|,raw]}: the length of the normalized URI, or of the raw one. */
    private void addUriLength(RuleOption option) {
        String[] parts = option.requireValue().split(",", -1);
        if (parts.length > 2) {
            throw Rejection.syntax("'urilen' takes a size test and at most one of norm or raw");
        }
        String form = parts.length == 2 ? parts[1].strip() : "norm";
        RuleBuffer buffer = switch (form) {
            case "norm" -> RuleBuffer.HTTP_URI;
            case "raw" -> RuleBuffer.HTTP_URI_RAW;
            default -> throw Rejection.syntax("'urilen' option '" + form + "' is neither norm nor raw");
        };
        conditions.add(new SizeMatch(buffer, List.of(), sizeTest(option, parts[0], 65_535)));
    }

    /**
     * {@code isdataat:[!]N[,relative][,rawbytes]}. A relative test belongs to the buffer of the
     * match before it; an absolute one to the sticky buffer, or, with none, to the raw payload, as
     * a content there would. {@code rawbytes} changes nothing for HTTP buffers and is accepted.
     */
    private void addDataAt(RuleOption option) {
        flushContent(); // the test follows its content's modifiers, so it cannot precede them
        String[] parts = option.requireValue().split(",", -1);
        String value = parts[0].strip();
        boolean negated = value.startsWith("!");
        String digits = (negated ? value.substring(1) : value).strip();
        boolean relative = false;
        for (int i = 1; i < parts.length; i++) {
            switch (parts[i].strip()) {
                case "relative" -> relative = true;
                case "rawbytes" -> { }
                default -> throw Rejection.syntax("'isdataat' option '" + parts[i].strip() + "' is neither relative nor rawbytes");
            }
        }
        if (digits.isEmpty() || !digits.chars().allMatch(c -> c >= '0' && c <= '9')) {
            throw Rejection.because("'isdataat' value '" + digits + "' is not a number; byte_extract variables are not supported");
        }
        if (digits.length() > 5 || Integer.parseInt(digits) > 65_535) {
            throw Rejection.syntax("'isdataat' value " + digits + " exceeds 65535");
        }
        int position = Integer.parseInt(digits);
        Place place = placeTest("isdataat", relative);
        if (place != null) {
            conditions.add(new DataAtMatch(place.buffer(), place.transforms(), position, relative, negated));
        }
    }

    /** {@code byte_test}; see {@link ByteTest} for the syntax and how a value is read. */
    private void addByteTest(RuleOption option) {
        flushContent();
        ByteTest test;
        try {
            test = ByteTest.parse(option.requireValue());
        } catch (IllegalArgumentException e) {
            throw Rejection.because("'byte_test': " + e.getMessage());
        }
        Place place = placeTest("byte_test", test.relative());
        if (place != null) {
            conditions.add(new ByteTestMatch(place.buffer(), place.transforms(), test));
        }
    }

    /**
     * Where a positional test such as {@code isdataat} reads, as Suricata 7 places it: the sticky
     * buffer when one is active, relative or not. A relative test there counts from the end of the
     * last match on that same view, or from its start if there is none, as Suricata's offset does
     * when it moves to a new buffer. With no sticky buffer, a relative test reads the buffer of
     * the match before it (a content with a legacy modifier); an absolute one reads raw payload:
     * this records that and returns null.
     */
    private Place placeTest(String keyword, boolean relative) {
        if (stickyBuffer != null) {
            return new Place(stickyBuffer, List.copyOf(transforms));
        }
        if (stickyBufferUnknown) {
            throw Rejection.because("'" + keyword + "' follows a buffer Aegis does not support");
        }
        if (relative) {
            Condition previous = lastMatch();
            if (previous == null) {
                throw Rejection.because("a relative '" + keyword + "' with no content or pcre before it is not supported");
            }
            return new Place(previous.buffer(), previous.transforms());
        }
        readsRawPayload = true;
        return null;
    }

    /** A buffer and the transforms that give a test its view. */
    private record Place(RuleBuffer buffer, List<Transform> transforms) {
    }

    /** The last content or pcre read so far, or null. */
    private Condition lastMatch() {
        for (int i = conditions.size() - 1; i >= 0; i--) {
            if (conditions.get(i) instanceof ContentMatch || conditions.get(i) instanceof PcreMatch) {
                return conditions.get(i);
            }
        }
        return null;
    }

    private static SizeTest sizeTest(RuleOption option, long max) {
        return sizeTest(option, option.requireValue(), max);
    }

    private static SizeTest sizeTest(RuleOption option, String text, long max) {
        try {
            return SizeTest.parse(text, max);
        } catch (IllegalArgumentException e) {
            throw Rejection.syntax("'" + option.name() + "': " + e.getMessage());
        }
    }

    private void startContent(RuleOption option) {
        flushContent();
        QuotedValue value = QuotedValue.parse(option.requireValue());
        pendingContent = new ContentDraft(ContentDecoder.decode(value.body()), value.negated());
    }

    private void addPcre(RuleOption option) {
        flushContent();
        ParsedPcre pcre = PcreTranslator.parse(option.requireValue());
        boolean flagged = pcre.bufferFlag() != null;
        RuleBuffer buffer = flagged ? pcre.bufferFlag() : stickyBuffer;
        if (buffer != null) {
            conditions.add(pcre.on(buffer, flagged ? List.of() : List.copyOf(transforms)));
        } else if (!stickyBufferUnknown) {
            readsRawPayload = true;
        }
    }

    /** Closes the content being built: no modifier can follow once another condition or buffer starts. */
    private void flushContent() {
        if (pendingContent == null) {
            return;
        }
        ContentDraft draft = pendingContent;
        pendingContent = null;
        boolean legacy = draft.legacyBuffer() != null;
        RuleBuffer buffer = legacy ? draft.legacyBuffer() : stickyBuffer;
        if (buffer != null) {
            conditions.add(draft.on(buffer, legacy ? List.of() : List.copyOf(transforms)));
        } else if (!draft.bufferUnknown() && !stickyBufferUnknown) {
            readsRawPayload = true;
        }
    }

    private ContentDraft contentFor(RuleOption option) {
        if (pendingContent == null) {
            throw Rejection.syntax("'" + option.name() + "' must directly follow a content");
        }
        return pendingContent;
    }

    private static int number(RuleOption option) {
        String text = option.requireValue();
        try {
            return Integer.parseInt(text);
        } catch (NumberFormatException notANumber) {
            throw Rejection.because("'" + option.name() + "' value '" + text
                    + "' is not a number; byte_extract variables are not supported");
        }
    }

    private static void checkFlow(RuleOption option) {
        for (String setting : option.requireValue().split(",")) {
            String name = setting.strip();
            if (RESPONSE_FLOW.contains(name)) {
                throw Rejection.response("flow '" + name + "'");
            }
            if (!HARMLESS_FLOW.contains(name)) {
                throw Rejection.because("flow setting '" + name + "' is not supported");
            }
        }
    }

    private static Map<String, RuleBuffer> indexBuffers(Function<RuleBuffer, String> keyword) {
        Map<String, RuleBuffer> index = new HashMap<>();
        for (RuleBuffer buffer : RuleBuffer.values()) {
            if (keyword.apply(buffer) != null) {
                index.put(keyword.apply(buffer), buffer);
            }
        }
        return index;
    }
}
