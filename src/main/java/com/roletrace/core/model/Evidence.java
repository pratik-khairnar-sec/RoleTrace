package com.roletrace.core.model;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Concrete evidence supporting a {@link Finding}: captures the exact exchange details,
 * including full request/response headers, sanitized payload bodies, and HTTP status codes.
 */
public final class Evidence {

    private final String description;
    private final String exchangeId;
    private final String method;
    private final String path;
    private final String url;
    private final int statusCode;
    private final long timestampMillis;
    private final String redactedDetail;
    private final Map<String, String> requestHeaders;
    private final String requestBody;
    private final Map<String, String> responseHeaders;
    private final String responseBody;

    public Evidence(String description, HttpExchange exchange, String redactedDetail) {
        this.description = description;
        this.exchangeId = exchange.exchangeId();
        this.method = exchange.method();
        this.path = exchange.path();
        this.url = exchange.url();
        this.statusCode = exchange.statusCode();
        this.timestampMillis = exchange.timestampMillis();
        this.redactedDetail = redactedDetail;
        this.requestHeaders = exchange.requestHeaders() != null ?
            new LinkedHashMap<>(exchange.requestHeaders()) : Collections.emptyMap();
        this.requestBody = exchange.requestBody() != null ? exchange.requestBody() : "";
        this.responseHeaders = exchange.responseHeaders() != null ?
            new LinkedHashMap<>(exchange.responseHeaders()) : Collections.emptyMap();
        this.responseBody = exchange.responseBody() != null ? exchange.responseBody() : "";
    }

    public String description()                   { return description; }
    public String exchangeId()                    { return exchangeId; }
    public String method()                        { return method; }
    public String path()                          { return path; }
    public String url()                           { return url; }
    public int statusCode()                       { return statusCode; }
    public long timestampMillis()                 { return timestampMillis; }
    public String redactedDetail()                { return redactedDetail; }
    public Map<String, String> requestHeaders()   { return Collections.unmodifiableMap(requestHeaders); }
    public String requestBody()                   { return requestBody; }
    public Map<String, String> responseHeaders()  { return Collections.unmodifiableMap(responseHeaders); }
    public String responseBody()                  { return responseBody; }

    /** Returns formatted raw HTTP request text suitable for display and PoC documentation. */
    public String formattedRequest() {
        StringBuilder sb = new StringBuilder();
        sb.append(method).append(" ").append(path.isBlank() ? "/" : path).append(" HTTP/1.1\n");
        for (Map.Entry<String, String> h : requestHeaders.entrySet()) {
            sb.append(h.getKey()).append(": ").append(h.getValue()).append("\n");
        }
        if (!requestBody.isBlank()) {
            sb.append("\n").append(requestBody);
        }
        return sb.toString();
    }

    /** Returns formatted raw HTTP response text suitable for display and PoC documentation. */
    public String formattedResponse() {
        StringBuilder sb = new StringBuilder();
        sb.append("HTTP/1.1 ").append(statusCode).append("\n");
        for (Map.Entry<String, String> h : responseHeaders.entrySet()) {
            sb.append(h.getKey()).append(": ").append(h.getValue()).append("\n");
        }
        if (!responseBody.isBlank()) {
            sb.append("\n").append(responseBody);
        }
        return sb.toString();
    }

    @Override
    public String toString() {
        return "[" + method + " " + path + " -> " + statusCode + "] " + description
                + (redactedDetail != null ? " (" + redactedDetail + ")" : "");
    }
}
