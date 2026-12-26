package com.roletrace.enterprise;

import com.roletrace.core.model.Finding;

import java.util.*;

/**
 * Module 14: Regression & delta engine comparing baseline vs. current finding fingerprints
 * to classify NEW, PERSISTENT, and RESOLVED findings across sprint releases.
 */
public final class BaselineDiffEngine {

    public record DiffResult(List<Finding> added, List<Finding> persistent, Set<String> resolvedFingerprints) {
        public boolean hasNewFindings() { return !added.isEmpty(); }
    }

    private BaselineDiffEngine() {}

    public static Set<String> snapshotFingerprints(List<Finding> findings) {
        Set<String> set = new LinkedHashSet<>();
        for (Finding f : FindingDeduplicator.deduplicate(findings)) {
            set.add(FindingDeduplicator.fingerprint(f));
        }
        return set;
    }

    public static DiffResult diff(Set<String> baselineFingerprints, List<Finding> currentFindings) {
        List<Finding> added = new ArrayList<>();
        List<Finding> persistent = new ArrayList<>();
        Set<String> seenCurrent = new LinkedHashSet<>();
        for (Finding f : FindingDeduplicator.deduplicate(currentFindings)) {
            String fp = FindingDeduplicator.fingerprint(f);
            seenCurrent.add(fp);
            if (baselineFingerprints.contains(fp)) persistent.add(f);
            else added.add(f);
        }
        Set<String> resolved = new LinkedHashSet<>(baselineFingerprints);
        resolved.removeAll(seenCurrent);
        return new DiffResult(added, persistent, resolved);
    }
}
