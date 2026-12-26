package com.roletrace.enterprise;

import com.roletrace.core.model.Finding;
import com.roletrace.util.Hashing;

import java.util.*;

/**
 * Module 11: Deterministic SHA-256 fingerprint deduplication preventing alert storms
 * across large enterprise scans.
 */
public final class FindingDeduplicator {

    private FindingDeduplicator() {}

    public static String fingerprint(Finding f) {
        String normalizedPath = RouteNormalizer.normalize(f.primaryPath());
        String key = String.join("|",
            safe(f.invariantId()),
            safe(f.targetHost()).toLowerCase(Locale.ROOT),
            safe(f.primaryMethod()).toUpperCase(Locale.ROOT),
            normalizedPath,
            safe(f.cwe())
        );
        return Hashing.sha256Hex(key);
    }

    public static List<Finding> deduplicate(List<Finding> findings) {
        Map<String, Finding> unique = new LinkedHashMap<>();
        for (Finding f : findings) {
            String fp = fingerprint(f);
            Finding existing = unique.get(fp);
            if (existing == null || f.severity().ordinal() > existing.severity().ordinal()) {
                unique.put(fp, f);
            }
        }
        return new ArrayList<>(unique.values());
    }

    private static String safe(String s) { return s == null ? "" : s.trim(); }
}
