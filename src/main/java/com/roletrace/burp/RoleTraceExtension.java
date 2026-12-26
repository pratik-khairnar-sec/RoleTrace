package com.roletrace.burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.handler.*;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.roletrace.core.RoleTraceEngine;
import com.roletrace.core.EngineConfig;
import com.roletrace.core.model.AuthEvent;
import com.roletrace.core.model.Confidence;
import com.roletrace.core.model.Finding;
import com.roletrace.core.model.Severity;
import com.roletrace.ui.RoleTraceTab;

import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/**
 * RoleTrace v2.1 entry point. Registers a passive {@link HttpHandler} that feeds every request/
 * response Burp observes (from any tool: Proxy, Repeater, Scanner, Intruder) into the
 * framework-agnostic {@link RoleTraceEngine}, and registers the RoleTrace suite tab.
 *
 * <p>v2.1 additions:</p>
 * <ul>
 *   <li>Real-time performance counters (exchanges/findings/chains/alerts tracked via {@link EngineConfig}).</li>
 *   <li>Enhanced static asset filtering with configurable depth controls.</li>
 *   <li>Graceful shutdown hook for ThreadPool cleanup.</li>
 *   <li>Version banner and invariant count in startup log.</li>
 * </ul>
 */
public class RoleTraceExtension implements BurpExtension {

    /** Current semantic version — referenced by startup banner, Telegram pings, and reports. */
    public static final String VERSION = "3.4.1";
    /** Total number of invariants registered by default (32 per-actor + 2 global). */
    public static final int TOTAL_INVARIANTS = 34;
    /** Total number of file analyzer rules (built-in regex patterns). */
    public static final int TOTAL_FILE_RULES = 20;

    private RoleTraceEngine engine;
    private final java.util.concurrent.ExecutorService ingestionExecutor = java.util.concurrent.Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "roletrace-ingest-worker");
        t.setDaemon(true);
        return t;
    });
    private final java.util.concurrent.ScheduledExecutorService debounceScheduler = java.util.concurrent.Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "roletrace-debounce-scheduler");
        t.setDaemon(true);
        return t;
    });
    private final java.util.concurrent.atomic.AtomicBoolean reevaluatePending = new java.util.concurrent.atomic.AtomicBoolean(false);

    private final java.util.concurrent.ExecutorService sitemapPublisher = java.util.concurrent.Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "roletrace-sitemap-publisher");
        t.setDaemon(true);
        return t;
    });

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("RoleTrace — Authentication & Authorization Security Research Platform");

        // Reset performance counters on each fresh extension load
        EngineConfig.resetCounters();

        engine = new RoleTraceEngine();
        MontoyaTrafficAdapter adapter = new MontoyaTrafficAdapter();
        engine.setActiveSender(new MontoyaActiveHttpSender(api, adapter));

        api.http().registerHttpHandler(new HttpHandler() {
            @Override
            public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent requestToBeSent) {
                return RequestToBeSentAction.continueWith(requestToBeSent);
            }

            @Override
            public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived responseReceived) {
                try {
                    HttpRequest req = responseReceived.initiatingRequest();
                    if (req == null) {
                        return ResponseReceivedAction.continueWith(responseReceived);
                    }

                    // Drop extension-originated traffic (prevents probe cascades and recursive feedback loops)
                    if (responseReceived.toolSource() != null
                            && responseReceived.toolSource().toolType() == burp.api.montoya.core.ToolType.EXTENSIONS) {
                        return ResponseReceivedAction.continueWith(responseReceived);
                    }

                    // Scope filter - fast path on Burp proxy thread
                    if (EngineConfig.isInScopeOnly()) {
                        String url = req.url();
                        if (url != null && !api.scope().isInScope(url)) {
                            EngineConfig.incrementExchangesSkipped();
                            return ResponseReceivedAction.continueWith(responseReceived);
                        }
                    }

                    // Static asset filter - fast path on Burp proxy thread
                    String path = req.path() != null ? req.path() : "";
                    if (EngineConfig.isFilterMedia() && isStaticAsset(path)) {
                        EngineConfig.incrementExchangesSkipped();
                        return ResponseReceivedAction.continueWith(responseReceived);
                    }

                    final String toolSource = responseReceived.toolSource() != null
                            ? responseReceived.toolSource().toolType().toString() : "UNKNOWN";

                    // Snapshot pure Java POJO exchange while Montoya buffers are active
                    final com.roletrace.core.model.HttpExchange exchange = adapter.toExchange(
                            req, responseReceived, toolSource);

                    // Asynchronous non-blocking handoff: Burp proxy thread continues immediately with 0ms delay!
                    ingestionExecutor.submit(() -> {
                        try {
                            EngineConfig.incrementExchangesProcessed();

                            AuthEvent event = engine.ingest(exchange);
                            if (event.classificationConfidence() >= 0.5) {
                                triggerDebouncedReevaluation();
                            }
                        } catch (Throwable t) {
                            api.logging().logToError("RoleTrace: worker failed to process exchange: " + t);
                        }
                    });
                } catch (RuntimeException e) {
                    api.logging().logToError("RoleTrace: failed to dispatch exchange: " + e);
                }
                return ResponseReceivedAction.continueWith(responseReceived);
            }
        });

        BurpActionHandler burpHandler = new BurpActionHandler() {
            @Override
            public void sendToRepeater(String rawRequest, String tabTitle) {
                try {
                    if (rawRequest != null && !rawRequest.isBlank()) {
                        String title = (tabTitle != null && !tabTitle.isBlank()) ? tabTitle : "RoleTrace PoC";
                        api.repeater().sendToRepeater(HttpRequest.httpRequest(rawRequest), title);
                    }
                } catch (Exception ex) {
                    api.logging().logToError("RoleTrace: Failed to send to Repeater: " + ex.getMessage());
                }
            }

            @Override
            public void sendToIntruder(String rawRequest) {
                try {
                    if (rawRequest != null && !rawRequest.isBlank()) {
                        api.intruder().sendToIntruder(HttpRequest.httpRequest(rawRequest));
                    }
                } catch (Exception ex) {
                    api.logging().logToError("RoleTrace: Failed to send to Intruder: " + ex.getMessage());
                }
            }
        };

        // Stream findings directly into Burp Suite Site Map / Target Issues completely off-thread!
        final Set<String> publishedFindingIds = Collections.synchronizedSet(new HashSet<>());
        engine.onFindings(findings -> {
            sitemapPublisher.submit(() -> {
                for (Finding f : findings) {
                    if (publishedFindingIds.add(f.findingId())) {
                        publishToBurpSiteMap(api, f);
                    }
                }
            });
        });

        RoleTraceTab tab = new RoleTraceTab(engine, burpHandler);
        api.userInterface().registerSuiteTab("RoleTrace", tab.component());
        // Preserve RoleTrace clean pure-white enterprise UI regardless of Burp host dark theme.

        // Register Native Burp Suite Context Menu Provider (Right-Click in Proxy/Logger/Repeater)
        api.userInterface().registerContextMenuItemsProvider(
                new RoleTraceContextMenuProvider(api, engine, adapter)
        );

        // Register Native Burp Suite HTTP Request & Response [RoleTrace] Tab Editors
        api.userInterface().registerHttpRequestEditorProvider(
                new RoleTraceHttpRequestEditorProvider(api, engine, adapter)
        );
        api.userInterface().registerHttpResponseEditorProvider(
                new RoleTraceHttpResponseEditorProvider(api, engine, adapter)
        );

        // Register shutdown hook for graceful cleanup
        api.extension().registerUnloadingHandler(() -> {
            engine.activeVerifier().shutdown();
            ingestionExecutor.shutdownNow();
            debounceScheduler.shutdownNow();
            sitemapPublisher.shutdownNow();
            api.logging().logToOutput("RoleTrace v" + VERSION + " unloading. " + EngineConfig.statisticsSummary());
        });

        // Startup banner
        int invariantCount = engine.invariantEngine().registered().size()
                           + engine.invariantEngine().registeredGlobal().size();
        api.logging().logToOutput(
            "╔══════════════════════════════════════════════════════════════╗\n" +
            "║   RoleTrace v" + VERSION + " — Authentication Security Platform     ║\n" +
            "║   " + invariantCount + " Invariants | " + TOTAL_FILE_RULES + " File Rules | PoC Studio & Burp Actions   ║\n" +
            "║   Active Verification Engine ✓ | Telegram Real-Time Alerts ✓ ║\n" +
            "║   Attack Chain Correlator ✓ | Zero False Positive Engine ✓   ║\n" +
            "╚══════════════════════════════════════════════════════════════╝"
        );
    }

    private void triggerDebouncedReevaluation() {
        if (reevaluatePending.compareAndSet(false, true)) {
            debounceScheduler.schedule(() -> {
                try {
                    reevaluatePending.set(false);
                    if (engine != null) {
                        engine.reevaluate();
                    }
                } catch (Throwable t) {
                    // defensive catch to keep scheduled executor alive
                }
            }, 800, java.util.concurrent.TimeUnit.MILLISECONDS);
        }
    }

    private static void publishToBurpSiteMap(MontoyaApi api, Finding f) {
        try {
            String baseUrl = "https://" + f.targetHost();
            for (com.roletrace.core.model.Evidence ev : f.evidence()) {
                if (ev.url() != null && !ev.url().isBlank()) {
                    baseUrl = ev.url();
                    break;
                }
            }

            String detail = "<p><b>RoleTrace Invariant:</b> " + f.invariantId() + "</p>"
                    + "<p>" + f.description() + "</p>"
                    + "<p><b>Actor:</b> " + f.actorId() + "<br>"
                    + "<b>State:</b> " + f.affectedState() + "<br>"
                    + "<b>CWE:</b> " + f.cwe() + " | <b>OWASP:</b> " + f.owasp() + "</p>";

            AuditIssue issue = AuditIssue.auditIssue(
                    "[RoleTrace] " + f.title(),
                    detail,
                    f.remediation() != null ? f.remediation() : "Enforce zero-trust state and token verification.",
                    baseUrl,
                    toBurpSeverity(f.severity()),
                    toBurpConfidence(f.confidence()),
                    "RoleTrace Authentication & Authorization Engine detected a verifiable security invariant violation.",
                    f.remediation(),
                    toBurpSeverity(f.severity())
            );

            api.siteMap().add(issue);
        } catch (Exception ex) {
            api.logging().logToError("RoleTrace: Failed to publish finding to Burp SiteMap: " + ex.getMessage());
        }
    }

    private static AuditIssueSeverity toBurpSeverity(Severity s) {
        if (s == null) return AuditIssueSeverity.INFORMATION;
        return switch (s) {
            case CRITICAL -> AuditIssueSeverity.HIGH;
            case HIGH -> AuditIssueSeverity.HIGH;
            case MEDIUM -> AuditIssueSeverity.MEDIUM;
            case LOW -> AuditIssueSeverity.LOW;
            default -> AuditIssueSeverity.INFORMATION;
        };
    }

    private static AuditIssueConfidence toBurpConfidence(Confidence c) {
        if (c == null) return AuditIssueConfidence.TENTATIVE;
        return switch (c) {
            case CONFIRMED -> AuditIssueConfidence.CERTAIN;
            case LIKELY -> AuditIssueConfidence.FIRM;
            default -> AuditIssueConfidence.TENTATIVE;
        };
    }

    private static boolean isStaticAsset(String path) {
        if (path == null) return false;
        String clean = path.split("\\?")[0].toLowerCase();
        // Only skip pure binary media - analyze JavaScript, HTML, JSON, MAP, and API routes!
        return clean.endsWith(".png") || clean.endsWith(".jpg") || clean.endsWith(".jpeg")
                || clean.endsWith(".gif") || clean.endsWith(".ico") || clean.endsWith(".webp")
                || clean.endsWith(".mp4") || clean.endsWith(".mp3") || clean.endsWith(".woff")
                || clean.endsWith(".woff2") || clean.endsWith(".ttf") || clean.endsWith(".eot")
                || clean.endsWith(".zip") || clean.endsWith(".gz") || clean.endsWith(".pdf")
                || clean.endsWith(".svg") || clean.endsWith(".avif");
    }
}
