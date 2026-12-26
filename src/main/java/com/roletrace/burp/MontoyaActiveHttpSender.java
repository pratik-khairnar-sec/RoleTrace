package com.roletrace.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.roletrace.core.model.HttpExchange;
import com.roletrace.prober.ActiveHttpSender;

import java.net.URI;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Montoya-backed implementation of {@link ActiveHttpSender}.
 *
 * <p>Dispatches non-destructive autonomous probes through Burp Suite's HTTP engine,
 * inheriting proxy upstream rules, SSL negotiation, and logging.</p>
 */
public class MontoyaActiveHttpSender implements ActiveHttpSender {

    private final MontoyaApi api;
    private final MontoyaTrafficAdapter adapter;
    private final ExecutorService executor = Executors.newFixedThreadPool(4, r -> {
        Thread t = new Thread(r, "roletrace-montoya-prober");
        t.setDaemon(true);
        return t;
    });

    public MontoyaActiveHttpSender(MontoyaApi api, MontoyaTrafficAdapter adapter) {
        this.api = api;
        this.adapter = adapter;
    }

    @Override
    public CompletableFuture<HttpExchange> send(HttpExchange request) {
        CompletableFuture<HttpExchange> future = new CompletableFuture<>();

        executor.submit(() -> {
            try {
                HttpRequest burpReq = toBurpRequest(request);
                if (burpReq == null) {
                    future.complete(null);
                    return;
                }

                HttpRequestResponse rr = api.http().sendRequest(burpReq);
                if (rr != null && rr.response() != null) {
                    HttpExchange responseExchange = adapter.toExchange(rr, "RoleTrace_ACTIVE_PROBE");
                    future.complete(responseExchange);
                } else {
                    future.complete(null);
                }
            } catch (Exception ex) {
                api.logging().logToError("RoleTrace Active Prober Error: " + ex.getMessage());
                future.complete(null);
            }
        });

        return future;
    }

    private HttpRequest toBurpRequest(HttpExchange exchange) {
        String raw = exchange.rawRequest();
        String urlStr = exchange.url();

        if (urlStr != null && !urlStr.isBlank()) {
            try {
                URI uri = URI.create(urlStr);
                String host = uri.getHost() != null ? uri.getHost() : exchange.host();
                int port = uri.getPort();
                boolean secure = "https".equalsIgnoreCase(uri.getScheme());
                if (port == -1) {
                    port = secure ? 443 : 80;
                }
                HttpService service = HttpService.httpService(host, port, secure);
                return HttpRequest.httpRequest(service, raw);
            } catch (Exception ignored) {
                // Fallback to raw request below
            }
        }

        return HttpRequest.httpRequest(raw);
    }
}
