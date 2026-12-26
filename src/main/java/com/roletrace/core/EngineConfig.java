package com.roletrace.core;

import java.util.concurrent.atomic.AtomicLong;

/**
 * Global operational flags and runtime statistics for the RoleTrace engine,
 * including scope boundaries, traffic filtering, scan depth controls, and
 * real-time performance metrics.
 *
 * <p>v2.1: Added scan statistics (exchanges processed, findings generated,
 * elapsed time), configurable scan depth, and rate-limit heuristic thresholds.</p>
 */
public final class EngineConfig {

    // ---- Operational flags ----
    private static volatile boolean inScopeOnly = false;
    private static volatile boolean filterMedia = true;
    private static volatile boolean deepJsAnalysis = true;
    private static volatile boolean autoAlertOnCritical = true;
    private static volatile boolean activeProbingEnabled = true;
    private static volatile boolean activeOtpReplayProbing = true;
    private static volatile boolean activeLogoutProbing = true;
    private static volatile boolean activeCorsProbing = true;
    private static volatile boolean activeIdorProbing = true;
    private static volatile boolean activeJwtNoneProbing = true;
    private static volatile boolean secretCanaryValidationEnabled = false; // Opt-in or safe canary testing
    private static volatile boolean strictZeroFalsePositiveMode = true; // Top 1% Zero False Positive Guard

    // ---- Scan depth / tuning ----
    /** Maximum number of admin routes to extract per file (prevents noise). */
    private static volatile int maxAdminRoutesPerFile = 5;
    /** Maximum snippet context chars around a matched pattern. */
    private static volatile int snippetContextChars = 60;
    /** Minimum OTP code length before triggering brute-force checks. */
    private static volatile int minOtpLengthForBruteForce = 4;
    /** Rate-limit threshold: consecutive failures before flagging. */
    private static volatile int rateLimitThreshold = 5;

    // ---- Performance counters (atomic for thread safety) ----
    private static final AtomicLong exchangesProcessed = new AtomicLong(0);
    private static final AtomicLong exchangesSkipped = new AtomicLong(0);
    private static final AtomicLong findingsGenerated = new AtomicLong(0);
    private static final AtomicLong fileFindingsGenerated = new AtomicLong(0);
    private static final AtomicLong attackChainsGenerated = new AtomicLong(0);
    private static final AtomicLong telegramAlertsSent = new AtomicLong(0);
    private static final AtomicLong activeProbesSent = new AtomicLong(0);
    private static final AtomicLong activeExploitsConfirmed = new AtomicLong(0);
    private static volatile long engineStartTimeMillis = System.currentTimeMillis();

    private EngineConfig() {}

    // ---- Scope flags ----
    public static boolean isInScopeOnly() { return inScopeOnly; }
    public static void setInScopeOnly(boolean val) { inScopeOnly = val; }

    public static boolean isFilterMedia() { return filterMedia; }
    public static void setFilterMedia(boolean val) { filterMedia = val; }

    public static boolean isDeepJsAnalysis() { return deepJsAnalysis; }
    public static void setDeepJsAnalysis(boolean val) { deepJsAnalysis = val; }

    public static boolean isAutoAlertOnCritical() { return autoAlertOnCritical; }
    public static void setAutoAlertOnCritical(boolean val) { autoAlertOnCritical = val; }

    // ---- Scan depth ----
    public static int getMaxAdminRoutesPerFile() { return maxAdminRoutesPerFile; }
    public static void setMaxAdminRoutesPerFile(int val) { maxAdminRoutesPerFile = Math.max(1, val); }

    public static int getSnippetContextChars() { return snippetContextChars; }
    public static void setSnippetContextChars(int val) { snippetContextChars = Math.max(20, val); }

    public static int getMinOtpLengthForBruteForce() { return minOtpLengthForBruteForce; }
    public static void setMinOtpLengthForBruteForce(int val) { minOtpLengthForBruteForce = Math.max(3, val); }

    public static int getRateLimitThreshold() { return rateLimitThreshold; }
    public static void setRateLimitThreshold(int val) { rateLimitThreshold = Math.max(2, val); }

    public static boolean isActiveProbingEnabled() { return activeProbingEnabled; }
    public static void setActiveProbingEnabled(boolean val) { activeProbingEnabled = val; }

    public static boolean isActiveOtpReplayProbing() { return activeOtpReplayProbing; }
    public static void setActiveOtpReplayProbing(boolean val) { activeOtpReplayProbing = val; }

    public static boolean isActiveLogoutProbing() { return activeLogoutProbing; }
    public static void setActiveLogoutProbing(boolean val) { activeLogoutProbing = val; }

    public static boolean isActiveCorsProbing() { return activeCorsProbing; }
    public static void setActiveCorsProbing(boolean val) { activeCorsProbing = val; }

    public static boolean isActiveIdorProbing() { return activeIdorProbing; }
    public static void setActiveIdorProbing(boolean val) { activeIdorProbing = val; }

    public static boolean isActiveJwtNoneProbing() { return activeJwtNoneProbing; }
    public static void setActiveJwtNoneProbing(boolean val) { activeJwtNoneProbing = val; }

    public static boolean isSecretCanaryValidationEnabled() { return secretCanaryValidationEnabled; }
    public static void setSecretCanaryValidationEnabled(boolean val) { secretCanaryValidationEnabled = val; }

    public static boolean isStrictZeroFalsePositiveMode() { return strictZeroFalsePositiveMode; }
    public static void setStrictZeroFalsePositiveMode(boolean val) { strictZeroFalsePositiveMode = val; }

    public static void incrementActiveProbesSent() { activeProbesSent.incrementAndGet(); }
    public static void incrementActiveExploitsConfirmed() { activeExploitsConfirmed.incrementAndGet(); }

    public static long getActiveProbesSent() { return activeProbesSent.get(); }
    public static long getActiveExploitsConfirmed() { return activeExploitsConfirmed.get(); }

    // ---- Performance counters ----
    public static void incrementExchangesProcessed() { exchangesProcessed.incrementAndGet(); }
    public static void incrementExchangesSkipped() { exchangesSkipped.incrementAndGet(); }
    public static void incrementFindingsGenerated() { findingsGenerated.incrementAndGet(); }
    public static void incrementFileFindingsGenerated() { fileFindingsGenerated.incrementAndGet(); }
    public static void incrementAttackChainsGenerated() { attackChainsGenerated.incrementAndGet(); }
    public static void incrementTelegramAlertsSent() { telegramAlertsSent.incrementAndGet(); }

    public static long getExchangesProcessed() { return exchangesProcessed.get(); }
    public static long getExchangesSkipped() { return exchangesSkipped.get(); }
    public static long getFindingsGenerated() { return findingsGenerated.get(); }
    public static long getFileFindingsGenerated() { return fileFindingsGenerated.get(); }
    public static long getAttackChainsGenerated() { return attackChainsGenerated.get(); }
    public static long getTelegramAlertsSent() { return telegramAlertsSent.get(); }

    /** Returns engine uptime in human-readable format. */
    public static String getUptime() {
        long elapsed = System.currentTimeMillis() - engineStartTimeMillis;
        long seconds = elapsed / 1000;
        long minutes = seconds / 60;
        long hours = minutes / 60;
        if (hours > 0) return hours + "h " + (minutes % 60) + "m " + (seconds % 60) + "s";
        if (minutes > 0) return minutes + "m " + (seconds % 60) + "s";
        return seconds + "s";
    }

    /** Resets all performance counters. */
    public static void resetCounters() {
        exchangesProcessed.set(0);
        exchangesSkipped.set(0);
        findingsGenerated.set(0);
        fileFindingsGenerated.set(0);
        attackChainsGenerated.set(0);
        telegramAlertsSent.set(0);
        activeProbesSent.set(0);
        activeExploitsConfirmed.set(0);
        engineStartTimeMillis = System.currentTimeMillis();
    }

    /** Returns a formatted summary of current engine statistics. */
    public static String statisticsSummary() {
        return String.format(
            "RoleTrace v2.1 Stats | Uptime: %s | Exchanges: %d (skipped: %d) | " +
            "Invariant Findings: %d | File Findings: %d | Attack Chains: %d | Telegram Alerts: %d | " +
            "Active Probes Sent: %d | Exploits Confirmed: %d",
            getUptime(), exchangesProcessed.get(), exchangesSkipped.get(),
            findingsGenerated.get(), fileFindingsGenerated.get(),
            attackChainsGenerated.get(), telegramAlertsSent.get(),
            activeProbesSent.get(), activeExploitsConfirmed.get()
        );
    }
}
