package com.roletrace.enterprise;

import com.roletrace.core.model.Confidence;
import com.roletrace.core.model.Finding;
import com.roletrace.core.model.Severity;

import java.util.List;

/**
 * Module 10: Business-weighted contextual risk scoring engine (0–100 scale) combining
 * CVSS base score, verification confidence, asset criticality, and ATO chain participation.
 */
public final class RiskScoringEngine {

    public enum AssetCriticality {
        TIER_1_CROWN_JEWEL(1.25),
        TIER_2_PRODUCTION(1.0),
        TIER_3_INTERNAL(0.75);

        final double weight;
        AssetCriticality(double weight) { this.weight = weight; }
    }

    private RiskScoringEngine() {}

    public static double scoreFinding(Finding f, AssetCriticality tier) {
        double base = (f.cvssScore() / 10.0) * 70.0;
        double confWeight = f.confidence() == Confidence.CONFIRMED ? 1.0 : (f.confidence() == Confidence.LIKELY ? 0.78 : 0.55);
        double chainBonus = f.chainId() != null && !f.chainId().isBlank() ? 18.0 : 0.0;
        double sevBonus = f.severity() == Severity.CRITICAL ? 12.0 : (f.severity() == Severity.HIGH ? 6.0 : 0.0);
        double raw = (base * confWeight + chainBonus + sevBonus) * tier.weight;
        return Math.min(100.0, Math.round(raw * 10.0) / 10.0);
    }

    public static double portfolioRiskScore(List<Finding> findings, AssetCriticality tier) {
        if (findings == null || findings.isEmpty()) return 0.0;
        double peak = 0.0;
        double sum = 0.0;
        for (Finding f : findings) {
            double s = scoreFinding(f, tier);
            peak = Math.max(peak, s);
            sum += s;
        }
        double avg = sum / findings.size();
        return Math.min(100.0, Math.round((peak * 0.7 + avg * 0.3) * 10.0) / 10.0);
    }

    public static String postureGrade(double portfolioScore) {
        if (portfolioScore < 15.0) return "A";
        if (portfolioScore < 35.0) return "B";
        if (portfolioScore < 55.0) return "C";
        if (portfolioScore < 75.0) return "D";
        return "F";
    }
}
