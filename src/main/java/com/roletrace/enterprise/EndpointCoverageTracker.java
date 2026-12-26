package com.roletrace.enterprise;

import java.util.*;

/**
 * Module 18: Tracks observed API route templates, HTTP methods, and distinct actor roles
 * tested to prove assessment coverage completeness to clients and auditors.
 */
public final class EndpointCoverageTracker {

    private final Map<String, Set<String>> actorsByRouteMethod = new LinkedHashMap<>();

    public synchronized void record(String method, String rawPath, String actorId) {
        String key = (method == null ? "GET" : method.toUpperCase(Locale.ROOT)) + " " + RouteNormalizer.normalize(rawPath);
        actorsByRouteMethod.computeIfAbsent(key, k -> new LinkedHashSet<>())
            .add(actorId == null || actorId.isBlank() ? "anonymous" : actorId);
    }

    public synchronized int uniqueRouteCount() {
        return actorsByRouteMethod.size();
    }

    public synchronized int multiActorRouteCount() {
        int count = 0;
        for (Set<String> actors : actorsByRouteMethod.values()) {
            if (actors.size() >= 2) count++;
        }
        return count;
    }

    public synchronized Set<String> observedRouteMethods() {
        return Collections.unmodifiableSet(new LinkedHashSet<>(actorsByRouteMethod.keySet()));
    }

    public synchronized double multiActorCoveragePercent() {
        if (actorsByRouteMethod.isEmpty()) return 0.0;
        return Math.round((multiActorRouteCount() * 1000.0) / actorsByRouteMethod.size()) / 10.0;
    }
}
