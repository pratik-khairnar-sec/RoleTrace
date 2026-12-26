package com.roletrace.core;

import com.roletrace.core.model.AuthEvent;
import com.roletrace.core.model.Finding;
import com.roletrace.core.model.FlowState;
import com.roletrace.core.model.HttpExchange;
import com.roletrace.correlator.AttackChain;
import com.roletrace.correlator.AttackPathCorrelator;
import com.roletrace.graph.FlowGraph;
import com.roletrace.graph.FlowGraphEngine;
import com.roletrace.interpreter.TrafficInterpreter;
import com.roletrace.invariants.InvariantEngine;
import com.roletrace.notify.TelegramAlertService;
import com.roletrace.tracker.TokenLifecycleTracker;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

/**
 * Top-level facade tying together every RoleTrace subsystem: traffic interpretation, token
 * lifecycle tracking, flow-graph construction, invariant evaluation, attack-path correlation,
 * and real-time Telegram alerting.
 *
 * <p>v2.1 additions:</p>
 * <ul>
 *   <li>Real-time performance counters via {@link EngineConfig}.</li>
 *   <li>Telegram real-time alerts on new findings and correlated attack chains.</li>
 *   <li>IDOR/BOLA invariants wired into the invariant engine.</li>
 *   <li>Startup ping to confirm Telegram connectivity when the extension loads.</li>
 *   <li>20+ file analyzer rules covering cloud/SaaS credential detection.</li>
 * </ul>
 *
 * <p>This is the single class the Burp extension entry point and the UI talk to;
 * everything else in {@code com.roletrace.core/interpreter/tracker/graph/invariants/correlator}
 * is framework-agnostic and independently unit-testable.</p>
 */
public final class RoleTraceEngine {

    private final TokenLifecycleTracker tracker         = new TokenLifecycleTracker();
    private final TrafficInterpreter    interpreter     = new TrafficInterpreter(tracker);
    private final FlowGraphEngine       graphEngine     = new FlowGraphEngine();
    private final InvariantEngine       invariantEngine = new InvariantEngine();
    private final AttackPathCorrelator  correlator      = new AttackPathCorrelator();
    private final TelegramAlertService  telegram        = new TelegramAlertService();
    private final com.roletrace.analyzer.FileAnalyzerEngine fileAnalyzer = new com.roletrace.analyzer.FileAnalyzerEngine();
    private final com.roletrace.prober.ActiveVerificationEngine activeVerifier = new com.roletrace.prober.ActiveVerificationEngine();
    private final com.roletrace.enterprise.EndpointCoverageTracker coverageTracker = new com.roletrace.enterprise.EndpointCoverageTracker();
    private final com.roletrace.enterprise.AuditTrailLogger auditLogger = new com.roletrace.enterprise.AuditTrailLogger();
    private final com.roletrace.enterprise.SlaTracker slaTracker = new com.roletrace.enterprise.SlaTracker();
    private final com.roletrace.enterprise.SuppressionRuleEngine suppressionEngine = new com.roletrace.enterprise.SuppressionRuleEngine();

    private final List<Consumer<AuthEvent>>    eventListeners   = new CopyOnWriteArrayList<>();
    private final List<Consumer<List<Finding>>> findingListeners = new CopyOnWriteArrayList<>();

    public RoleTraceEngine() {
        // Fire startup ping to confirm Telegram is reachable when the extension loads.
        telegram.sendStartupPing();
    }

    /** Feeds one HTTP exchange through the whole pipeline. Thread-safe. */
    public AuthEvent ingest(HttpExchange exchange) {
        AuthEvent event;
        synchronized (this) {
            String probableActor = interpreter.resolveActorId(exchange);
            FlowState currentState = graphEngine.forActor(probableActor).currentState();
            event = interpreter.interpret(exchange, currentState);
            graphEngine.ingest(event);
            coverageTracker.record(exchange.method(), exchange.path(), probableActor);
        }

        // 2. Perform deep static analysis on script/file responses (JS bundles, HTML, JSON APIs)
        List<com.roletrace.analyzer.FileFinding> fileFindings = fileAnalyzer.analyze(exchange);
        for (com.roletrace.analyzer.FileFinding ff : fileFindings) {
            EngineConfig.incrementFileFindingsGenerated();
            if (ff.severity() == com.roletrace.core.model.Severity.CRITICAL || ff.severity() == com.roletrace.core.model.Severity.HIGH) {
                telegram.alertOnFileFinding(ff, exchange.host());
            }
        }

        // 3. Autonomous active verification (dispatches probes if criteria met)
        activeVerifier.inspectAndProbe(event, exchange, this);

        // Outside lock to prevent deadlocks
        for (Consumer<AuthEvent> l : eventListeners) {
            try {
                l.accept(event);
            } catch (Throwable ignored) {}
        }
        return event;
    }

    /**
     * Re-runs every invariant across all tracked actors, sends Telegram alerts for any new
     * high-severity findings, and returns the current full finding set.
     */
    public List<Finding> reevaluate() {
        List<Finding> findings;
        synchronized (this) {
            findings = new java.util.ArrayList<>(invariantEngine.evaluateAll(graphEngine, tracker));

            // Merge file & client-side JS logic findings
            for (com.roletrace.analyzer.FileFinding ff : fileAnalyzer.allFindings()) {
                findings.add(fileAnalyzer.toEngineFinding(ff, null));
            }

            // Track finding count
            for (Finding f : findings) {
                EngineConfig.incrementFindingsGenerated();
            }

            // Real-time Telegram alerts — async, never blocks the Burp thread.
            telegram.alertOnNewFindings(findings);

            // Alert on new attack chains too
            List<AttackChain> chains = correlator.correlate(findings);
            for (AttackChain chain : chains) {
                EngineConfig.incrementAttackChainsGenerated();
                telegram.alertOnAttackChain(chain);
            }
            auditLogger.record("REEVALUATE", "findings=" + findings.size() + " chains=" + chains.size() + " routes=" + coverageTracker.uniqueRouteCount());
        }

        // Dispatched OUTSIDE the monitor lock — completely prevents deadlock with Burp / UI threads!
        for (Consumer<List<Finding>> l : findingListeners) {
            try {
                l.accept(findings);
            } catch (Throwable ignored) {}
        }
        return findings;
    }

    public List<AttackChain> correlateChains(List<Finding> findings) {
        return correlator.correlate(findings);
    }

    public void onEvent(Consumer<AuthEvent> listener)           { eventListeners.add(listener); }
    public void onFindings(Consumer<List<Finding>> listener)    { findingListeners.add(listener); }

    public TrafficInterpreter   trafficInterpreter() { return interpreter; }
    public FlowGraphEngine      flowGraphEngine()  { return graphEngine; }
    public TokenLifecycleTracker tokenTracker()    { return tracker; }
    public InvariantEngine       invariantEngine() { return invariantEngine; }
    public TelegramAlertService  telegram()        { return telegram; }
    public com.roletrace.analyzer.FileAnalyzerEngine fileAnalyzer() { return fileAnalyzer; }
    public com.roletrace.prober.ActiveVerificationEngine activeVerifier() { return activeVerifier; }
    public com.roletrace.enterprise.EndpointCoverageTracker coverageTracker() { return coverageTracker; }
    public com.roletrace.enterprise.AuditTrailLogger auditLogger() { return auditLogger; }
    public com.roletrace.enterprise.SlaTracker slaTracker() { return slaTracker; }
    public com.roletrace.enterprise.SuppressionRuleEngine suppressionEngine() { return suppressionEngine; }
    public void setActiveSender(com.roletrace.prober.ActiveHttpSender sender) { activeVerifier.setSender(sender); }

    public List<FlowGraph> actorGraphs() { return List.copyOf(graphEngine.allGraphs()); }
}
