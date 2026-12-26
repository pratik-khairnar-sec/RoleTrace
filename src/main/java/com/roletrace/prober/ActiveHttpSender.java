package com.roletrace.prober;

import com.roletrace.core.model.HttpExchange;
import java.util.concurrent.CompletableFuture;

/**
 * Strategy interface for actively dispatching HTTP probe requests.
 *
 * <p>Decouples the active verification engine from Burp's Montoya API, allowing
 * standalone execution, mock implementations, and end-to-end unit testing.</p>
 */
public interface ActiveHttpSender {

    /**
     * Sends an HTTP request and asynchronously returns the resulting HTTP exchange with response.
     *
     * @param request the request exchange to send
     * @return CompletableFuture holding the responded HttpExchange, or null if transmission failed
     */
    CompletableFuture<HttpExchange> send(HttpExchange request);
}
