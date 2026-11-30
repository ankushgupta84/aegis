package io.aegis.http;

/**
 * The parts of an HTTP request a rule can inspect. Each maps to one Suricata sticky buffer.
 *
 * <p>Every buffer is exposed as a {@link String} in which each char is one byte (ISO-8859-1), so
 * byte-oriented rule patterns compare directly against it.
 */
public enum RuleBuffer {

    /** {@code http.method}: the request method, as sent. */
    HTTP_METHOD("http.method", "http_method"),

    /**
     * {@code http.uri}: the request target, percent-decoded once with repeated slashes collapsed.
     * Dot segments are left in place so traversal stays visible to rules.
     */
    HTTP_URI("http.uri", "http_uri"),

    /** {@code http.uri.raw}: the request target exactly as sent. */
    HTTP_URI_RAW("http.uri.raw", "http_raw_uri"),

    /** {@code http.header}: all headers as {@code Name: value\r\n} lines, in the order sent. */
    HTTP_HEADER("http.header", "http_header"),

    /**
     * {@code http.header_names}: the header names in the order sent, each followed by
     * {@code \r\n}, after a leading {@code \r\n} and before a closing extra one, as Suricata
     * lays it out: {@code \r\nHost\r\nAccept\r\n\r\n}. A repeated name appears once, at its
     * first position and in its first spelling, as in libhtp's header table.
     */
    HTTP_HEADER_NAMES("http.header_names", null),

    /** {@code http.host}: the Host header, lowercased, without the port. */
    HTTP_HOST("http.host", "http_host"),

    /**
     * {@code http.user_agent}: the User-Agent header value. This and the other single-header
     * buffers join repeated headers with {@code ", "}, as libhtp does for Suricata, so a second
     * copy of a header cannot hide from rules behind a harmless first one.
     */
    HTTP_USER_AGENT("http.user_agent", "http_user_agent"),

    /** {@code http.cookie}: the Cookie header value. */
    HTTP_COOKIE("http.cookie", "http_cookie"),

    /** {@code http.content_type}: the Content-Type header value. */
    HTTP_CONTENT_TYPE("http.content_type", "http_content_type"),

    /** {@code http.content_len}: the Content-Length header value, as sent. */
    HTTP_CONTENT_LEN("http.content_len", null),

    /** {@code http.accept}: the Accept header value. */
    HTTP_ACCEPT("http.accept", null),

    /** {@code http.accept_enc}: the Accept-Encoding header value. */
    HTTP_ACCEPT_ENC("http.accept_enc", null),

    /** {@code http.accept_lang}: the Accept-Language header value. */
    HTTP_ACCEPT_LANG("http.accept_lang", null),

    /** {@code http.connection}: the Connection header value. */
    HTTP_CONNECTION("http.connection", null),

    /** {@code http.referer}: the Referer header value. */
    HTTP_REFERER("http.referer", null),

    /** {@code http.protocol}: the protocol version from the request line, such as {@code HTTP/1.1}. */
    HTTP_PROTOCOL("http.protocol", null),

    /**
     * {@code http.start}: the request line and the headers, each line ending in {@code \r\n},
     * then an empty line: {@code GET / HTTP/1.1\r\nHost: a\r\n\r\n}. The headers are rebuilt
     * as {@code Name: value}, as in {@code http.header}, not copied byte for byte.
     */
    HTTP_START("http.start", null),

    /** {@code http.request_body}: the body, up to the scan limit. */
    HTTP_REQUEST_BODY("http.request_body", "http_client_body"),

    /** {@code http.request_line}: method, raw target, and version as sent. */
    HTTP_REQUEST_LINE("http.request_line", null);

    private final String stickyKeyword;
    private final String legacyModifier;

    RuleBuffer(String stickyKeyword, String legacyModifier) {
        this.stickyKeyword = stickyKeyword;
        this.legacyModifier = legacyModifier;
    }

    /** The Suricata sticky-buffer keyword, e.g. {@code http.uri}. */
    public String stickyKeyword() {
        return stickyKeyword;
    }

    /** The older content-modifier spelling, e.g. {@code http_uri}, or null if there is none. */
    public String legacyModifier() {
        return legacyModifier;
    }
}
