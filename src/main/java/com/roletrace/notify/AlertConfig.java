package com.roletrace.notify;

import java.io.*;
import java.nio.file.*;
import java.util.Properties;
import java.util.prefs.Preferences;

/**
 * Configuration and persistent storage for RoleTrace Telegram Real-Time Alerts.
 *
 * <p>Supports both persistent user-editable settings (persisted across Burp Suite restarts
 * via Java Preferences and fallback config file in ~/.roletrace/alerts.properties) and
 * default fallbacks.</p>
 */
public final class AlertConfig {

    // SECURITY: never hardcode a real bot token or chat id here. These must stay empty so the
    // extension ships with Telegram alerts OFF until the tester deliberately enters their own
    // credentials via the UI. A real token was found hardcoded here during review (since revoked)
    // - this is exactly the class of bug RoleTrace itself exists to catch, so it cannot ship in
    // RoleTrace's own source.
    public static final String DEFAULT_BOT_TOKEN = "";
    public static final String DEFAULT_CHAT_ID   = "";
    public static final String DEFAULT_MIN_SEV   = "MEDIUM";
    public static final boolean DEFAULT_EVIDENCE = true;
    public static final boolean DEFAULT_ENABLED  = false;

    // Legacy static fields kept for backwards-compatibility
    public static String BOT_TOKEN                 = DEFAULT_BOT_TOKEN;
    public static String CHAT_ID                   = DEFAULT_CHAT_ID;
    public static String MIN_SEVERITY_TO_ALERT     = DEFAULT_MIN_SEV;
    public static boolean INCLUDE_EVIDENCE_IN_ALERT = DEFAULT_EVIDENCE;
    public static boolean ALERTS_ENABLED           = DEFAULT_ENABLED;

    private static final String PREF_KEY_TOKEN     = "telegram_bot_token";
    private static final String PREF_KEY_CHAT      = "telegram_chat_id";
    private static final String PREF_KEY_SEV       = "telegram_min_severity";
    private static final String PREF_KEY_EVIDENCE  = "telegram_include_evidence";
    private static final String PREF_KEY_ENABLED   = "telegram_alerts_enabled";

    private static final Object LOCK = new Object();
    private static volatile boolean loaded = false;

    static {
        load();
    }

    private AlertConfig() {}

    /**
     * Loads saved configuration from Java Preferences or config file.
     */
    public static void load() {
        synchronized (LOCK) {
            try {
                Preferences prefs = Preferences.userNodeForPackage(AlertConfig.class);
                BOT_TOKEN = prefs.get(PREF_KEY_TOKEN, DEFAULT_BOT_TOKEN);
                CHAT_ID = prefs.get(PREF_KEY_CHAT, DEFAULT_CHAT_ID);
                MIN_SEVERITY_TO_ALERT = prefs.get(PREF_KEY_SEV, DEFAULT_MIN_SEV);
                INCLUDE_EVIDENCE_IN_ALERT = prefs.getBoolean(PREF_KEY_EVIDENCE, DEFAULT_EVIDENCE);
                ALERTS_ENABLED = prefs.getBoolean(PREF_KEY_ENABLED, DEFAULT_ENABLED);
            } catch (Exception ex) {
                // Fallback to properties file in ~/.roletrace/alerts.properties
                loadFromFile();
            }
            loaded = true;
        }
    }

    /**
     * Saves current configuration to Java Preferences and fallback config file.
     */
    public static void save(String token, String chat, String minSev, boolean includeEvidence, boolean enabled) {
        synchronized (LOCK) {
            BOT_TOKEN = (token != null && !token.isBlank()) ? token.trim() : DEFAULT_BOT_TOKEN;
            CHAT_ID = (chat != null && !chat.isBlank()) ? chat.trim() : DEFAULT_CHAT_ID;
            MIN_SEVERITY_TO_ALERT = (minSev != null && !minSev.isBlank()) ? minSev.trim() : DEFAULT_MIN_SEV;
            INCLUDE_EVIDENCE_IN_ALERT = includeEvidence;
            ALERTS_ENABLED = enabled;

            try {
                Preferences prefs = Preferences.userNodeForPackage(AlertConfig.class);
                prefs.put(PREF_KEY_TOKEN, BOT_TOKEN);
                prefs.put(PREF_KEY_CHAT, CHAT_ID);
                prefs.put(PREF_KEY_SEV, MIN_SEVERITY_TO_ALERT);
                prefs.putBoolean(PREF_KEY_EVIDENCE, INCLUDE_EVIDENCE_IN_ALERT);
                prefs.putBoolean(PREF_KEY_ENABLED, ALERTS_ENABLED);
                prefs.flush();
            } catch (Exception ignored) {}

            saveToFile();
        }
    }

    /** Resets configuration to original defaults. */
    public static void resetToDefaults() {
        save(DEFAULT_BOT_TOKEN, DEFAULT_CHAT_ID, DEFAULT_MIN_SEV, DEFAULT_EVIDENCE, DEFAULT_ENABLED);
    }

    private static Path getConfigFile() {
        String userHome = System.getProperty("user.home", ".");
        return Paths.get(userHome, ".roletrace", "alerts.properties");
    }

    private static void loadFromFile() {
        try {
            Path file = getConfigFile();
            if (Files.exists(file)) {
                Properties props = new Properties();
                try (InputStream in = Files.newInputStream(file)) {
                    props.load(in);
                    BOT_TOKEN = props.getProperty("bot_token", DEFAULT_BOT_TOKEN);
                    CHAT_ID = props.getProperty("chat_id", DEFAULT_CHAT_ID);
                    MIN_SEVERITY_TO_ALERT = props.getProperty("min_severity", DEFAULT_MIN_SEV);
                    INCLUDE_EVIDENCE_IN_ALERT = Boolean.parseBoolean(props.getProperty("include_evidence", String.valueOf(DEFAULT_EVIDENCE)));
                    ALERTS_ENABLED = Boolean.parseBoolean(props.getProperty("enabled", String.valueOf(DEFAULT_ENABLED)));
                }
            }
        } catch (Exception ignored) {}
    }

    private static void saveToFile() {
        try {
            Path file = getConfigFile();
            if (file.getParent() != null && !Files.exists(file.getParent())) {
                Files.createDirectories(file.getParent());
            }
            Properties props = new Properties();
            props.setProperty("bot_token", BOT_TOKEN);
            props.setProperty("chat_id", CHAT_ID);
            props.setProperty("min_severity", MIN_SEVERITY_TO_ALERT);
            props.setProperty("include_evidence", String.valueOf(INCLUDE_EVIDENCE_IN_ALERT));
            props.setProperty("enabled", String.valueOf(ALERTS_ENABLED));
            try (OutputStream out = Files.newOutputStream(file)) {
                props.store(out, "RoleTrace Telegram Alert Configuration");
            }
        } catch (Exception ignored) {}
    }
}
