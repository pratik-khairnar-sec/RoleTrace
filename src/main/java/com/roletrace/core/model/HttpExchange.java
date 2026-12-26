package com.roletrace.core.model;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A framework-agnostic representation of a single HTTP request/response pair.
 *
 * <p>The core analysis engine (interpreter, tracker, invariants, correlator) is deliberately
 * built against this plain-Java model instead of Burp's {@code HttpRequestResponse} type.
 * This keeps the entire analysis engine unit-testable outside of Burp's runtime, and keeps
 * the Montoya API dependency isolated to a single thin adapter layer
 * ({@code com.roletrace.burp.MontoyaTrafficAdapter}).</p>
 */
public final class HttpExchange {

    private final String exchangeId;
    private final String method;
    private final String url;
    private final String host;
    private final String path;
    private final Map<String, String> requestHeaders;
    private final String requestBody;
    private final int statusCode;
    private final Map<String, String> responseHeaders;
    private final String responseBody;
    private final long timestampMillis;
    private final String toolSource;

    private HttpExchange(Builder b) {
        this.exchangeId = b.exchangeId;
        this.method = b.method;
        this.url = b.url;
        this.host = b.host;
        this.path = b.path;
        this.requestHeaders = Collections.unmodifiableMap(new LinkedHashMap<>(b.requestHeaders));
        this.requestBody = b.requestBody == null ? "" : b.requestBody;
        this.statusCode = b.statusCode;
        this.responseHeaders = Collections.unmodifiableMap(new LinkedHashMap<>(b.responseHeaders));
        this.responseBody = b.responseBody == null ? "" : b.responseBody;
        this.timestampMillis = b.timestampMillis;
        this.toolSource = b.toolSource;
    }

    public String exchangeId() { return exchangeId; }
    public String method() { return method; }
    public String url() { return url; }
    public String host() { return host; }
    public String path() { return path; }
    public Map<String, String> requestHeaders() { return requestHeaders; }
    public String requestBody() { return requestBody; }
    public int statusCode() { return statusCode; }
    public Map<String, String> responseHeaders() { return responseHeaders; }
    public String responseBody() { return responseBody; }
    public long timestampMillis() { return timestampMillis; }
    public String toolSource() { return toolSource; }

    public String header(Map<String, String> headers, String name) {
        for (Map.Entry<String, String> e : headers.entrySet()) {
            if (e.getKey().equalsIgnoreCase(name)) return e.getValue();
        }
        return null;
    }

    public String requestHeader(String name) { return header(requestHeaders, name); }
    public String responseHeader(String name) { return header(responseHeaders, name); }

    /**
     * Generates an executable, production-ready Kali Linux terminal cURL reproduction command.
     */
    public String toCurl() {
        StringBuilder curl = new StringBuilder();
        curl.append("curl -i -s -k -X ").append(method != null ? method : "GET").append(" ");
        String scheme = (url != null && url.startsWith("https")) ? "https://" : "http://";
        String targetHost = (host != null && !host.isBlank()) ? host : "localhost";
        String targetPath = (path != null && !path.isBlank()) ? path : "/";
        curl.append("\"").append(scheme).append(targetHost).append(targetPath).append("\"");

        if (requestHeaders != null) {
            for (Map.Entry<String, String> entry : requestHeaders.entrySet()) {
                if (entry.getKey().equalsIgnoreCase("Content-Length") || entry.getKey().equalsIgnoreCase("Host")) continue;
                curl.append(" \\\n  -H \"").append(entry.getKey()).append(": ")
                    .append(entry.getValue().replace("\"", "\\\"")).append("\"");
            }
        }

        if (requestBody != null && !requestBody.isBlank()) {
            curl.append(" \\\n  --data '").append(requestBody.replace("'", "\\'")).append("'");
        }
        return curl.toString();
    }

    public Builder toBuilder() {
        Builder b = new Builder();
        b.exchangeId(this.exchangeId);
        b.method(this.method);
        b.url(this.url);
        b.host(this.host);
        b.path(this.path);
        for (Map.Entry<String, String> h : this.requestHeaders.entrySet()) {
            b.requestHeader(h.getKey(), h.getValue());
        }
        b.requestBody(this.requestBody);
        b.statusCode(this.statusCode);
        for (Map.Entry<String, String> h : this.responseHeaders.entrySet()) {
            b.responseHeader(h.getKey(), h.getValue());
        }
        b.responseBody(this.responseBody);
        b.timestampMillis(this.timestampMillis);
        b.toolSource(this.toolSource);
        return b;
    }

    public String rawRequest() {
        StringBuilder sb = new StringBuilder();
        String p = (path == null || path.isBlank()) ? "/" : path;
        sb.append(method).append(" ").append(p).append(" HTTP/1.1\r\n");
        if (requestHeader("Host") == null && host != null && !host.isBlank()) {
            sb.append("Host: ").append(host).append("\r\n");
        }
        for (Map.Entry<String, String> entry : requestHeaders.entrySet()) {
            sb.append(entry.getKey()).append(": ").append(entry.getValue()).append("\r\n");
        }
        sb.append("\r\n");
        if (requestBody != null && !requestBody.isEmpty()) {
            sb.append(requestBody);
        }
        return sb.toString();
    }

    public static Builder builder() { return new Builder(); }

    public static final class Builder {
        private String exchangeId = java.util.UUID.randomUUID().toString();
        private String method = "GET";
        private String url = "";
        private String host = "";
        private String path = "";
        private final Map<String, String> requestHeaders = new LinkedHashMap<>();
        private String requestBody = "";
        private int statusCode = 0;
        private final Map<String, String> responseHeaders = new LinkedHashMap<>();
        private String responseBody = "";
        private long timestampMillis = System.currentTimeMillis();
        private String toolSource = "unknown";

        public Builder exchangeId(String v) { this.exchangeId = v; return this; }
        public Builder method(String v) { this.method = v; return this; }
        public Builder url(String v) { this.url = v; return this; }
        public Builder host(String v) { this.host = v; return this; }
        public Builder path(String v) { this.path = v; return this; }
        public Builder requestHeader(String k, String v) { this.requestHeaders.put(k, v); return this; }
        public Builder removeRequestHeader(String k) {
            this.requestHeaders.keySet().removeIf(header -> header.equalsIgnoreCase(k));
            return this;
        }
        public Builder replaceRequestHeader(String k, String v) {
            removeRequestHeader(k);
            return requestHeader(k, v);
        }
        public Builder requestBody(String v) { this.requestBody = v; return this; }
        public Builder statusCode(int v) { this.statusCode = v; return this; }
        public Builder responseHeader(String k, String v) { this.responseHeaders.put(k, v); return this; }
        public Builder responseBody(String v) { this.responseBody = v; return this; }
        public Builder timestampMillis(long v) { this.timestampMillis = v; return this; }
        public Builder toolSource(String v) { this.toolSource = v; return this; }

        public HttpExchange build() { return new HttpExchange(this); }
    }
}
