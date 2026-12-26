package com.roletrace.notify;

import com.roletrace.core.model.Finding;
import com.roletrace.core.model.Evidence;
import com.roletrace.core.model.Severity;
import com.roletrace.correlator.AttackChain;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Set;
import java.util.concurrent.*;

/**
 * Delivers real-time vulnerability alerts and audit reports to a Telegram chat/channel via the Telegram Bot API.
 *
 * <p>Uses reliable HTML formatting with full PoC steps, HTTP request/response evidence,
 * and support for sending standalone report documents via multipart/form-data.</p>
 */
public final class TelegramAlertService {

    private static final String SEND_URL = "https://api.telegram.org/bot%s/sendMessage";
    private static final String DOC_URL  = "https://api.telegram.org/bot%s/sendDocument";
    private static final String ME_URL   = "https://api.telegram.org/bot%s/getMe";
    private static final int CONNECT_TIMEOUT_MS = 8_000;
    private static final int READ_TIMEOUT_MS    = 15_000;

    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter
        .ofPattern("yyyy-MM-dd HH:mm:ss z").withZone(ZoneId.systemDefault());

    private volatile String  botToken;
    private volatile String  chatId;
    private volatile String  minSeverity;
    private volatile boolean includeEvidence;
    private volatile boolean enabled;

    private final Set<String> alreadyAlerted = ConcurrentHashMap.newKeySet();
    private final ExecutorService pool = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "roletrace-telegram-alert");
        t.setDaemon(true);
        return t;
    });

    public record TestResult(boolean success, int httpCode, String message, String botUsername) {}

    public TelegramAlertService() {
        this(AlertConfig.BOT_TOKEN, AlertConfig.CHAT_ID,
             AlertConfig.MIN_SEVERITY_TO_ALERT, AlertConfig.INCLUDE_EVIDENCE_IN_ALERT,
             AlertConfig.ALERTS_ENABLED);
    }

    public TelegramAlertService(String botToken, String chatId,
                                String minSeverity, boolean includeEvidence, boolean enabled) {
        this.botToken = botToken != null ? botToken.trim() : "";
        this.chatId = chatId != null ? chatId.trim() : "";
        this.minSeverity = minSeverity != null ? minSeverity.trim() : "MEDIUM";
        this.includeEvidence = includeEvidence;
        this.enabled = enabled;
    }

    public void updateConfig(String token, String chat, String minSev, boolean includeEv, boolean isEnabled) {
        this.botToken = token != null ? token.trim() : "";
        this.chatId = chat != null ? chat.trim() : "";
        this.minSeverity = minSev != null ? minSev.trim() : "MEDIUM";
        this.includeEvidence = includeEv;
        this.enabled = isEnabled;
    }

    public String getBotToken()        { return botToken; }
    public String getChatId()          { return chatId; }
    public String getMinSeverity()     { return minSeverity; }
    public boolean isIncludeEvidence() { return includeEvidence; }
    public boolean isEnabled()         { return enabled; }

    public boolean isConfigured() {
        return enabled && !botToken.isBlank() && !chatId.isBlank();
    }

    /** Synchronously tests Telegram credentials and delivers a test ping. */
    public TestResult testConnection(String testToken, String testChatId) {
        String token = (testToken != null && !testToken.isBlank()) ? testToken.trim() : this.botToken;
        String chat  = (testChatId != null && !testChatId.isBlank()) ? testChatId.trim() : this.chatId;

        if (token.isBlank()) return new TestResult(false, 0, "Bot Token cannot be blank.", "");
        if (chat.isBlank()) return new TestResult(false, 0, "Chat ID cannot be blank.", "");

        String botUsername = "";
        try {
            URL meUrl = new URL(String.format(ME_URL, token));
            HttpURLConnection meConn = (HttpURLConnection) meUrl.openConnection();
            meConn.setConnectTimeout(CONNECT_TIMEOUT_MS);
            meConn.setReadTimeout(READ_TIMEOUT_MS);
            meConn.setRequestMethod("GET");

            int meCode = meConn.getResponseCode();
            if (meCode != 200) {
                return new TestResult(false, meCode, "Invalid Bot Token (HTTP " + meCode + ")", "");
            }

            try (InputStream in = meConn.getInputStream()) {
                String body = new String(in.readAllBytes(), StandardCharsets.UTF_8);
                int userIdx = body.indexOf("\"username\":\"");
                if (userIdx != -1) {
                    int end = body.indexOf("\"", userIdx + 12);
                    if (end != -1) botUsername = body.substring(userIdx + 12, end);
                }
            }
        } catch (Exception ex) {
            return new TestResult(false, 0, "Connection error: " + ex.getMessage(), "");
        }

        String testMsg = "🔐 <b>RoleTrace v2.0 — Telegram Notification Verified</b>\n\n"
            + "✅ <b>Status:</b> Operational & Connected\n"
            + "🤖 <b>Bot:</b> @" + escapeHtml(botUsername) + "\n"
            + "🎯 <b>Chat ID:</b> <code>" + escapeHtml(chat) + "</code>\n"
            + "⚡ <b>Engine:</b> 23 Security Invariants Active\n"
            + "🕐 <b>Timestamp:</b> " + escapeHtml(TIME_FMT.format(Instant.now())) + "\n\n"
            + "<i>Real-time vulnerability alerts and PoC reports will stream here.</i>";

        try {
            URL sendUrl = new URL(String.format(SEND_URL, token));
            HttpURLConnection sendConn = (HttpURLConnection) sendUrl.openConnection();
            sendConn.setConnectTimeout(CONNECT_TIMEOUT_MS);
            sendConn.setReadTimeout(READ_TIMEOUT_MS);
            sendConn.setRequestMethod("POST");
            sendConn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            sendConn.setDoOutput(true);

            String json = "{\"chat_id\":\"" + chat + "\","
                        + "\"parse_mode\":\"HTML\","
                        + "\"text\":" + jsonString(testMsg) + ","
                        + "\"disable_web_page_preview\":true}";

            try (OutputStream os = sendConn.getOutputStream()) {
                os.write(json.getBytes(StandardCharsets.UTF_8));
            }

            int sendCode = sendConn.getResponseCode();
            if (sendCode == 200) {
                return new TestResult(true, 200, "Success! Verified with @" + botUsername + " (Chat " + chat + ").", botUsername);
            } else {
                return new TestResult(false, sendCode, "Chat ID delivery failed (HTTP " + sendCode + "). Ensure bot is started.", botUsername);
            }
        } catch (Exception ex) {
            return new TestResult(false, 0, "Dispatch error: " + ex.getMessage(), botUsername);
        }
    }

    /** Asynchronously alerts on new findings meeting the configured severity threshold. */
    public void alertOnNewFindings(List<Finding> findings) {
        if (!isConfigured()) return;
        for (Finding f : findings) {
            if (!meetsMinSeverity(f.severity())) continue;
            String dedup = f.invariantId() + "|" + f.actorId() + "|" + f.title();
            if (alreadyAlerted.add(dedup)) {
                pool.submit(() -> sendAlert(f));
            }
        }
    }

    /** Asynchronously sends correlated attack-chain alerts. */
    public void alertOnAttackChain(AttackChain chain) {
        if (!isConfigured()) return;
        String dedup = "chain|" + chain.actorId() + "|" + chain.overallSeverity();
        if (alreadyAlerted.add(dedup)) {
            pool.submit(() -> sendChainAlert(chain));
        }
    }

    /** Sends a startup ping on extension launch. */
    public void sendStartupPing() {
        if (!isConfigured()) return;
        pool.submit(() -> {
            String msg = "🔐 <b>RoleTrace v2.0 — Online & Active</b>\n\n"
                + "Authentication Security Platform is active and observing Burp traffic.\n"
                + "<i>Real-time vulnerability alerts and PoCs will appear here.</i>\n\n"
                + "⚡ <b>Active Monitors:</b>\n"
                + "• OTP Replay Invariants\n"
                + "• Cross-Actor IDOR / BOLA Matrix\n"
                + "• Session Hijacking & Fixation\n"
                + "• Password Reset Multi-Step Poisoning\n"
                + "• JWT Algorithm Confusion & Weak Key\n"
                + "• Account Takeover (ATO) Correlator";
            post(msg);
        });
    }

    /**
     * Sends a full audit report document (HTML or Markdown) directly to Telegram.
     */
    public boolean sendDocumentReport(String filename, byte[] content, String caption) {
        if (!isConfigured()) return false;
        String boundary = "---RoleTraceBoundary" + System.currentTimeMillis();
        String LINE_FEED = "\r\n";
        try {
            URL url = new URL(String.format(DOC_URL, botToken));
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(CONNECT_TIMEOUT_MS);
            conn.setReadTimeout(READ_TIMEOUT_MS);
            conn.setRequestMethod("POST");
            conn.setRequestProperty("Content-Type", "multipart/form-data; boundary=" + boundary);
            conn.setDoOutput(true);

            try (OutputStream os = conn.getOutputStream()) {
                // chat_id
                os.write(("--" + boundary + LINE_FEED).getBytes(StandardCharsets.UTF_8));
                os.write(("Content-Disposition: form-data; name=\"chat_id\"" + LINE_FEED + LINE_FEED).getBytes(StandardCharsets.UTF_8));
                os.write((chatId + LINE_FEED).getBytes(StandardCharsets.UTF_8));

                // caption
                if (caption != null && !caption.isBlank()) {
                    os.write(("--" + boundary + LINE_FEED).getBytes(StandardCharsets.UTF_8));
                    os.write(("Content-Disposition: form-data; name=\"caption\"" + LINE_FEED + LINE_FEED).getBytes(StandardCharsets.UTF_8));
                    os.write((caption + LINE_FEED).getBytes(StandardCharsets.UTF_8));
                    os.write(("--" + boundary + LINE_FEED).getBytes(StandardCharsets.UTF_8));
                    os.write(("Content-Disposition: form-data; name=\"parse_mode\"" + LINE_FEED + LINE_FEED).getBytes(StandardCharsets.UTF_8));
                    os.write(("HTML" + LINE_FEED).getBytes(StandardCharsets.UTF_8));
                }

                // document
                os.write(("--" + boundary + LINE_FEED).getBytes(StandardCharsets.UTF_8));
                os.write(("Content-Disposition: form-data; name=\"document\"; filename=\"" + filename + "\"" + LINE_FEED).getBytes(StandardCharsets.UTF_8));
                os.write(("Content-Type: application/octet-stream" + LINE_FEED + LINE_FEED).getBytes(StandardCharsets.UTF_8));
                os.write(content);
                os.write(LINE_FEED.getBytes(StandardCharsets.UTF_8));

                os.write(("--" + boundary + "--" + LINE_FEED).getBytes(StandardCharsets.UTF_8));
                os.flush();
            }

            int code = conn.getResponseCode();
            return code == 200;
        } catch (Exception ex) {
            System.err.println("RoleTrace Telegram sendDocument error: " + ex.getMessage());
            return false;
        }
    }

    /** Asynchronously sends alerts for leaked credentials, OTP leaks, and client-side logic flaws. */
    public void alertOnFileFinding(com.roletrace.analyzer.FileFinding ff, String host) {
        if (!isConfigured()) return;
        String domain = (host != null && !host.isBlank()) ? host : ff.targetHost();
        String dedup = "file|" + domain + "|" + ff.filePath() + "|" + ff.title();
        if (alreadyAlerted.add(dedup)) {
            pool.submit(() -> sendFileAlert(ff, domain));
        }
    }

    /**
     * Sends a domain-specific audit report document directly to Telegram with domain-branded filename and caption.
     */
    public boolean sendDomainReport(String domain, byte[] content, int findingCount, int chainCount) {
        String cleanDomain = (domain == null || domain.isBlank()) ? "general" : domain.replaceAll("[^a-zA-Z0-9_.-]", "_");
        String filename = "RoleTrace_PoC_" + cleanDomain + ".html";
        String caption = "🌐 <b>Target Domain:</b> <code>" + escapeHtml(domain) + "</code>\n"
            + "📋 <b>Dedicated Security Audit Report</b> — " + findingCount + " Vulnerability Finding(s)"
            + (chainCount > 0 ? " | " + chainCount + " Correlated Attack Chain(s)" : "") + "\n"
            + "⚡ Generated by RoleTrace v2.0 Invariant & Logic Hunter";
        return sendDocumentReport(filename, content, caption);
    }

    private void sendFileAlert(com.roletrace.analyzer.FileFinding ff, String domain) {
        String severityEmoji = severityEmoji(ff.severity());
        StringBuilder sb = new StringBuilder();
        sb.append(severityEmoji).append(" <b>[").append(escapeHtml(domain)).append("] LEAKED CREDENTIAL / LOGIC FLAW</b>\n\n");
        sb.append("🌐 <b>Target Domain:</b> <code>").append(escapeHtml(domain)).append("</code>\n");
        sb.append("📛 <b>Vulnerability:</b> <b>").append(escapeHtml(ff.title())).append("</b>\n");
        sb.append("🎯 <b>Risk:</b> <code>").append(ff.severity()).append("</code> (").append(escapeHtml(ff.confidence())).append(")\n");
        sb.append("📂 <b>Source File:</b> <code>").append(escapeHtml(ff.filePath()))
          .append("</code> (Line ").append(ff.lineNumber()).append(")\n");
        if (ff.extractedSecret() != null && !ff.extractedSecret().isBlank()) {
            sb.append("🔑 <b>Leaked Secret / Credential:</b> <code>").append(escapeHtml(ff.extractedSecret())).append("</code>\n");
        }
        sb.append("🔖 <b>CWE:</b> <code>").append(escapeHtml(ff.cwe())).append("</code> | <b>OWASP:</b> <code>")
          .append(escapeHtml(ff.owasp())).append("</code>\n\n");

        sb.append("🔑 <b>Leaked Code / Snippet:</b>\n<pre>")
          .append(escapeHtml(truncate(ff.matchedSnippet(), 300))).append("</pre>\n\n");

        sb.append("⚡ <b>Reproduction PoC / Console Exploit:</b>\n<pre>")
          .append(escapeHtml(truncate(ff.exploitPoc(), 450))).append("</pre>\n\n");

        String fileCurl = buildFileCurl(ff, domain);
        if (!fileCurl.isBlank()) {
            sb.append("💻 <b>Kali Linux cURL (Copy &amp; Paste):</b>\n<pre><code>")
              .append(escapeHtml(fileCurl)).append("</code></pre>\n\n");
        }

        if (ff.rawRequest() != null && !ff.rawRequest().isBlank()) {
            sb.append("📨 <b>HTTP Request:</b>\n<pre>")
              .append(escapeHtml(truncate(ff.rawRequest(), 250))).append("</pre>\n\n");
        }

        sb.append("🕐 <i>Detected: ").append(escapeHtml(TIME_FMT.format(Instant.ofEpochMilli(ff.timestampMillis())))).append("</i>\n");
        sb.append("⚠️ <i>Verified client-side flaw detected by RoleTrace File Analyzer.</i>");

        post(sb.toString());
    }

    private void sendAlert(Finding f) {
        String domain = f.targetHost();
        String severityEmoji = severityEmoji(f.severity());

        StringBuilder sb = new StringBuilder();
        sb.append(severityEmoji).append(" <b>[").append(escapeHtml(domain)).append("] RoleTrace VULNERABILITY ALERT</b>\n\n");
        sb.append("🌐 <b>Target Domain:</b> <code>").append(escapeHtml(domain)).append("</code>\n");
        sb.append("📛 <b>").append(escapeHtml(f.title())).append("</b>\n\n");
        sb.append("🎯 <b>Severity:</b> <code>").append(f.severity()).append("</code> (CVSS: <b>")
          .append(f.cvssScore()).append("</b>) | <b>Confidence:</b> ")
          .append(escapeHtml(f.confidence().toString())).append("\n");
        sb.append("👤 <b>Actor:</b> <code>").append(escapeHtml(f.actorId())).append("</code>\n");
        sb.append("🔖 <b>CWE:</b> <code>").append(escapeHtml(f.cwe())).append("</code> | <b>OWASP:</b> <code>")
          .append(escapeHtml(f.owasp())).append("</code>\n");
        if (f.affectedState() != null) {
            sb.append("🔄 <b>State:</b> <code>").append(escapeHtml(f.affectedState().toString())).append("</code>\n");
        }
        sb.append("\n📝 <b>Description:</b>\n").append(escapeHtml(truncate(f.description(), 350))).append("\n\n");

        sb.append("⚡ <b>Proof of Concept (PoC):</b>\n<pre>")
          .append(escapeHtml(truncate(f.pocSteps(), 500))).append("</pre>\n\n");

        String curlCmd = buildCurl(f);
        if (!curlCmd.isBlank()) {
            sb.append("💻 <b>Kali Linux cURL (Copy &amp; Paste):</b>\n<pre><code>")
              .append(escapeHtml(curlCmd)).append("</code></pre>\n\n");
        }

        if (includeEvidence && !f.evidence().isEmpty()) {
            sb.append("🧪 <b>HTTP Evidence (").append(f.evidence().size()).append(" item(s)):</b>\n");
            for (Evidence e : f.evidence().subList(0, Math.min(2, f.evidence().size()))) {
                sb.append("↳ <code>").append(escapeHtml(e.method())).append(" ")
                  .append(escapeHtml(e.path())).append("</code> → <code>")
                  .append(e.statusCode()).append("</code>\n");

                if (!e.formattedRequest().isBlank()) {
                    sb.append("<b>Request:</b>\n<pre>").append(escapeHtml(truncate(e.formattedRequest(), 250))).append("</pre>\n");
                }
                if (!e.formattedResponse().isBlank()) {
                    sb.append("<b>Response:</b>\n<pre>").append(escapeHtml(truncate(e.formattedResponse(), 250))).append("</pre>\n");
                }
            }
            sb.append("\n");
        }

        if (f.remediation() != null && !f.remediation().isBlank()) {
            sb.append("🛠 <b>Remediation:</b>\n<i>").append(escapeHtml(truncate(f.remediation(), 250))).append("</i>\n\n");
        }
        sb.append("🕐 <i>Detected: ").append(escapeHtml(TIME_FMT.format(Instant.ofEpochMilli(f.detectedAtMillis())))).append("</i>");

        post(sb.toString());
    }

    private void sendChainAlert(AttackChain chain) {
        String domain = chain.steps().isEmpty() ? "target.local" : chain.steps().get(0).targetHost();
        StringBuilder sb = new StringBuilder();
        sb.append("🚨🚨 <b>[").append(escapeHtml(domain)).append("] ATTACK CHAIN — ACCOUNT TAKEOVER PATH</b>\n\n");
        sb.append("🌐 <b>Target Domain:</b> <code>").append(escapeHtml(domain)).append("</code>\n");
        sb.append("👤 <b>Actor:</b> <code>").append(escapeHtml(chain.actorId())).append("</code>\n");
        sb.append("⚡ <b>Combined Severity:</b> <code>").append(escapeHtml(chain.overallSeverity().name())).append("</code>\n");
        sb.append("🔗 <b>Correlated Steps:</b> ").append(chain.steps().size()).append("\n\n");
        sb.append("📖 <b>Chain Narrative:</b>\n<i>").append(escapeHtml(truncate(chain.narrative(), 600))).append("</i>\n\n");
        sb.append("🪜 <b>Attack Execution Sequence:</b>\n");
        int i = 1;
        for (Finding f : chain.steps()) {
            sb.append(i++).append(". ").append(severityEmoji(f.severity()))
              .append(" <b>").append(escapeHtml(f.title())).append("</b> (").append(f.cwe()).append(")\n");
        }
        sb.append("\n⚠️ <i>This chain represents a critical, verified multi-step account takeover vulnerability path.</i>");
        post(sb.toString());
    }

    private void post(String htmlText) {
        if (!isConfigured()) return;
        try {
            URL url = new URL(String.format(SEND_URL, botToken));
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(CONNECT_TIMEOUT_MS);
            conn.setReadTimeout(READ_TIMEOUT_MS);
            conn.setRequestMethod("POST");
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            conn.setDoOutput(true);

            String json = "{\"chat_id\":\"" + chatId + "\","
                        + "\"parse_mode\":\"HTML\","
                        + "\"text\":" + jsonString(htmlText) + ","
                        + "\"disable_web_page_preview\":true}";

            try (OutputStream os = conn.getOutputStream()) {
                os.write(json.getBytes(StandardCharsets.UTF_8));
            }

            int code = conn.getResponseCode();
            if (code != 200) {
                System.err.println("RoleTrace Telegram alert error HTTP " + code);
            }
        } catch (Exception e) {
            System.err.println("RoleTrace Telegram alert error: " + e.getMessage());
        }
    }

    private boolean meetsMinSeverity(Severity s) {
        return switch (minSeverity.toUpperCase()) {
            case "LOW" -> true;
            case "MEDIUM" -> s == Severity.MEDIUM || s == Severity.HIGH || s == Severity.CRITICAL;
            case "HIGH" -> s == Severity.HIGH || s == Severity.CRITICAL;
            case "CRITICAL" -> s == Severity.CRITICAL;
            default -> true;
        };
    }

    private static String severityEmoji(Severity s) {
        return switch (s) {
            case CRITICAL -> "🔴";
            case HIGH     -> "🟠";
            case MEDIUM   -> "🟡";
            case LOW      -> "🔵";
            case INFO     -> "ℹ️";
        };
    }

    public static String escapeHtml(String text) {
        if (text == null) return "";
        return text.replace("&", "&amp;")
                   .replace("<", "&lt;")
                   .replace(">", "&gt;");
    }

    private static String jsonString(String s) {
        return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"")
                       .replace("\n", "\\n").replace("\r", "") + "\"";
    }

    private static String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() <= max ? s : s.substring(0, max) + "…";
    }

    public static String buildCurl(Finding f) {
        if (f == null || f.evidence().isEmpty()) return "";
        Evidence ev = f.evidence().get(0);
        return buildCurlFromEvidence(ev, f.targetHost());
    }

    public static String buildCurlFromEvidence(Evidence ev, String fallbackHost) {
        if (ev == null) return "";
        StringBuilder curl = new StringBuilder();
        curl.append("curl -i -s -X ").append(ev.method()).append(" ");
        String host = ev.requestHeaders().getOrDefault("Host", fallbackHost != null ? fallbackHost : "localhost");
        String scheme = "http";
        if (ev.url() != null && ev.url().startsWith("https://")) {
            scheme = "https";
        }
        curl.append("\"").append(scheme).append("://").append(host).append(ev.path().isBlank() ? "/" : ev.path()).append("\"");
        for (var entry : ev.requestHeaders().entrySet()) {
            if (!entry.getKey().equalsIgnoreCase("Host") && !entry.getKey().equalsIgnoreCase("Content-Length")) {
                curl.append(" \\\n  -H \"").append(entry.getKey()).append(": ").append(entry.getValue().replace("\"", "\\\"")).append("\"");
            }
        }
        if (ev.requestBody() != null && !ev.requestBody().isBlank()) {
            curl.append(" \\\n  --data '").append(ev.requestBody().replace("'", "'\\''")).append("'");
        }
        return curl.toString();
    }

    public static String extractFullCurl(String text) {
        if (text == null || !text.contains("curl ")) return "";
        StringBuilder sb = new StringBuilder();
        boolean capturing = false;
        for (String line : text.split("\r?\n")) {
            String trimmed = line.trim();
            if (!capturing) {
                if (trimmed.startsWith("curl ") || trimmed.startsWith("curl.exe ")) {
                    capturing = true;
                    sb.append(trimmed);
                    if (!trimmed.endsWith("\\")) {
                        break;
                    }
                    sb.append("\n");
                }
            } else {
                sb.append("  ").append(trimmed);
                if (!trimmed.endsWith("\\")) {
                    break;
                }
                sb.append("\n");
            }
        }
        return sb.toString().trim();
    }

    public static String buildFileCurl(com.roletrace.analyzer.FileFinding ff, String domain) {
        if (ff == null) return "";
        String extracted = extractFullCurl(ff.exploitPoc());
        if (!extracted.isBlank()) {
            return extracted;
        }
        String host = (domain != null && !domain.isBlank()) ? domain : ff.targetHost();
        String path = ff.filePath() != null ? ff.filePath() : "/";
        return "curl -i -s \"http://" + host + (path.startsWith("/") ? path : "/" + path) + "\"";
    }
}
