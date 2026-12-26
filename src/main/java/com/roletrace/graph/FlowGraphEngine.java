package com.roletrace.graph;

import com.roletrace.core.model.AuthEvent;

import java.util.Collection;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Owns one {@link FlowGraph} per tracked actor and routes incoming {@link AuthEvent}s to the
 * right graph. Thread-safe: Burp delivers HTTP traffic on multiple concurrent threads.
 */
public final class FlowGraphEngine {

    private final Map<String, FlowGraph> graphsByActor = new ConcurrentHashMap<>();

    public FlowGraph forActor(String actorId) {
        return graphsByActor.computeIfAbsent(actorId, FlowGraph::new);
    }

    public void ingest(AuthEvent event) {
        FlowGraph graph = forActor(event.actorId());
        graph.applyEvent(event);
    }

    public Collection<FlowGraph> allGraphs() {
        return graphsByActor.values();
    }
}
