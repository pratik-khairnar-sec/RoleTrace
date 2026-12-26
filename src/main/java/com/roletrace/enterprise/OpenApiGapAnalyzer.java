package com.roletrace.enterprise;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Module 19: Compares OpenAPI JSON documented paths against observed Burp traffic
 * to surface undocumented Shadow APIs and untested documented routes.
 */
public final class OpenApiGapAnalyzer {

    public record GapReport(Set<String> documentedRoutes, Set<String> shadowApis, Set<String> untestedRoutes) {
        public double testedPercent() {
            if (documentedRoutes.isEmpty()) return 0.0;
            int tested = documentedRoutes.size() - untestedRoutes.size();
            return Math.round((tested * 1000.0) / documentedRoutes.size()) / 10.0;
        }
    }

    private static final Pattern PATH_KEY = Pattern.compile("\"(/[^\"\\s]*)\"\\s*:\\s*\\{");

    private OpenApiGapAnalyzer() {}

    public static Set<String> extractDocumentedPaths(String openApiJson) {
        Set<String> paths = new LinkedHashSet<>();
        if (openApiJson == null || openApiJson.isBlank()) return paths;
        int idx = openApiJson.indexOf("\"paths\"");
        String slice = idx >= 0 ? openApiJson.substring(idx) : openApiJson;
        Matcher m = PATH_KEY.matcher(slice);
        while (m.find()) {
            String raw = m.group(1);
            // Normalize OpenAPI {param} placeholders to canonical token style for comparison
            paths.add(normalizeSpecPath(raw));
        }
        return paths;
    }

    public static GapReport analyze(String openApiJson, Set<String> observedRouteMethods) {
        Set<String> documented = extractDocumentedPaths(openApiJson);
        Set<String> observedPaths = new LinkedHashSet<>();
        for (String rm : observedRouteMethods) {
            int sp = rm.indexOf(' ');
            String p = sp >= 0 ? rm.substring(sp + 1) : rm;
            observedPaths.add(normalizeSpecPath(p));
        }
        Set<String> shadow = new LinkedHashSet<>(observedPaths);
        shadow.removeAll(documented);

        Set<String> untested = new LinkedHashSet<>(documented);
        untested.removeAll(observedPaths);
        return new GapReport(documented, shadow, untested);
    }

    private static String normalizeSpecPath(String p) {
        return RouteNormalizer.normalize(p).replaceAll("\\{[^}]+\\}", "{param}");
    }
}
