package com.roletrace.burp;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.roletrace.core.model.HttpExchange;

/**
 * The single point of contact between the Montoya API and RoleTrace's framework-agnostic
 * core engine. Converts a Burp request/response pair into a {@link HttpExchange} so the
 * interpreter/tracker/invariant engine never need to know Burp's types exist. Keeping this
 * adapter thin and isolated is what allows the entire core engine to be unit-tested without a
 * running Burp instance.
 */
public final class MontoyaTrafficAdapter {

    /** Used from {@code HttpHandler#handleHttpResponseReceived}, where a response is always available. */
    public HttpExchange toExchange(HttpRequest req, HttpResponse resp, String toolSource) {
        HttpExchange.Builder b = HttpExchange.builder()
                .exchangeId(java.util.UUID.randomUUID().toString())
                .method(req.method())
                .url(req.url())
                .host(req.httpService() != null ? req.httpService().host() : "")
                .path(req.path())
                .requestBody(req.bodyToString())
                .timestampMillis(System.currentTimeMillis())
                .toolSource(toolSource);

        for (HttpHeader h : req.headers()) {
            b.requestHeader(h.name(), h.value());
        }
        if (resp != null) {
            b.statusCode(resp.statusCode());
            b.responseBody(resp.bodyToString());
            for (HttpHeader h : resp.headers()) {
                b.responseHeader(h.name(), h.value());
            }
        }
        return b.build();
    }

    /** Convenience overload for code (e.g. history replay / tests) that already has a combined pair. */
    public HttpExchange toExchange(HttpRequestResponse rr, String toolSource) {
        return toExchange(rr.request(), rr.response(), toolSource);
    }
}
