package com.roletrace.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.Selection;
import burp.api.montoya.ui.editor.extension.EditorCreationContext;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpResponseEditor;
import burp.api.montoya.ui.editor.extension.HttpResponseEditorProvider;
import com.roletrace.analyzer.FileFinding;
import com.roletrace.core.RoleTraceEngine;
import com.roletrace.core.model.HttpExchange;
import com.roletrace.interpreter.TrafficInterpreter;

import javax.swing.*;
import javax.swing.border.CompoundBorder;
import javax.swing.border.EmptyBorder;
import javax.swing.border.MatteBorder;
import java.awt.*;
import java.awt.datatransfer.StringSelection;
import java.util.List;

/**
 * Native Burp Suite HTTP Response Editor Tab Provider for RoleTrace.
 *
 * <p>Registers an official {@code [RoleTrace]} tab directly inside Burp Suite's native
 * HTTP Response Viewer across Proxy, Logger, Repeater, Intruder, and Target SiteMap.</p>
 */
public final class RoleTraceHttpResponseEditorProvider implements HttpResponseEditorProvider {

    private final MontoyaApi            api;
    private final RoleTraceEngine       engine;
    private final MontoyaTrafficAdapter adapter;

    public RoleTraceHttpResponseEditorProvider(MontoyaApi api, RoleTraceEngine engine, MontoyaTrafficAdapter adapter) {
        this.api = api;
        this.engine = engine;
        this.adapter = adapter;
    }

    @Override
    public ExtensionProvidedHttpResponseEditor provideHttpResponseEditor(EditorCreationContext creationContext) {
        return new RoleTraceHttpResponseEditor(api, engine, adapter);
    }

    private static final class RoleTraceHttpResponseEditor implements ExtensionProvidedHttpResponseEditor {

        private final MontoyaApi            api;
        private final RoleTraceEngine       engine;
        private final MontoyaTrafficAdapter adapter;

        private HttpRequestResponse currentRequestResponse;
        private HttpResponse        currentHttpResponse;

        private final JPanel    rootPanel       = new JPanel(new BorderLayout());
        private final JLabel    statusBadge     = new JLabel("Status: -");
        private final JLabel    errorDisambig   = new JLabel("Type: Clean Response");
        private final JLabel    secretsBadge    = new JLabel("Secrets: None");
        private final JTextArea analysisArea    = new JTextArea();
        private final JLabel    statusMsgLabel  = new JLabel("Ready");

        private static final Color BG_DARK      = new Color(0x2B, 0x2B, 0x2B);
        private static final Color BG_HEADER    = new Color(0x31, 0x33, 0x35);
        private static final Color BORDER_COLOR = new Color(0x3C, 0x3F, 0x41);
        private static final Color TEXT_COLOR   = new Color(0xDF, 0xE1, 0xE5);
        private static final Color ORANGE       = new Color(0xFF, 0x66, 0x33);
        private static final Color RED          = new Color(0xE7, 0x4C, 0x3C);
        private static final Color GREEN        = new Color(0x2E, 0xCC, 0x71);

        RoleTraceHttpResponseEditor(MontoyaApi api, RoleTraceEngine engine, MontoyaTrafficAdapter adapter) {
            this.api = api;
            this.engine = engine;
            this.adapter = adapter;
            buildUi();
        }

        private void buildUi() {
            rootPanel.setBackground(BG_DARK);
            rootPanel.setBorder(BorderFactory.createEmptyBorder(6, 6, 6, 6));

            // Top Status Bar
            JPanel topBar = new JPanel(new BorderLayout(8, 0));
            topBar.setBackground(BG_HEADER);
            topBar.setBorder(new CompoundBorder(
                new MatteBorder(0, 0, 1, 0, BORDER_COLOR),
                new EmptyBorder(6, 10, 6, 10)
            ));

            JPanel leftMeta = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 0));
            leftMeta.setOpaque(false);

            JLabel brand = new JLabel("RoleTrace");
            brand.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 12));
            brand.setForeground(ORANGE);

            statusBadge.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 11));
            statusBadge.setForeground(TEXT_COLOR);

            errorDisambig.setFont(new Font(Font.SANS_SERIF, Font.PLAIN, 11));
            errorDisambig.setForeground(GREEN);

            secretsBadge.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 11));
            secretsBadge.setForeground(TEXT_COLOR);

            leftMeta.add(brand);
            leftMeta.add(new JSeparator(SwingConstants.VERTICAL));
            leftMeta.add(statusBadge);
            leftMeta.add(errorDisambig);
            leftMeta.add(secretsBadge);

            topBar.add(leftMeta, BorderLayout.WEST);

            // Center Analysis Area
            analysisArea.setEditable(false);
            analysisArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
            analysisArea.setBackground(BG_DARK);
            analysisArea.setForeground(TEXT_COLOR);
            analysisArea.setCaretColor(TEXT_COLOR);
            analysisArea.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
            JScrollPane scroll = new JScrollPane(analysisArea);
            scroll.setBorder(new MatteBorder(1, 1, 1, 1, BORDER_COLOR));

            // Bottom Action Bar
            JPanel botBar = new JPanel(new BorderLayout(6, 0));
            botBar.setBackground(BG_HEADER);
            botBar.setBorder(new CompoundBorder(
                new MatteBorder(1, 0, 0, 0, BORDER_COLOR),
                new EmptyBorder(4, 8, 4, 8)
            ));

            JPanel actionButtons = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
            actionButtons.setOpaque(false);

            JButton btnCors = compactBtn("Run CORS Probe", ORANGE);
            btnCors.addActionListener(e -> runCorsProbe());

            JButton btnCopyResp = compactBtn("Copy Response Body", new Color(0x3C, 0x3F, 0x41));
            btnCopyResp.addActionListener(e -> copyResponseBody());

            JButton btnBounty = compactBtn("Copy Bug Bounty Report", new Color(0x3C, 0x3F, 0x41));
            btnBounty.addActionListener(e -> copyBountyReport());

            actionButtons.add(btnCors);
            actionButtons.add(btnCopyResp);
            actionButtons.add(btnBounty);

            statusMsgLabel.setFont(new Font(Font.SANS_SERIF, Font.PLAIN, 11));
            statusMsgLabel.setForeground(new Color(0x9E, 0xA2, 0xA8));

            botBar.add(actionButtons, BorderLayout.WEST);
            botBar.add(statusMsgLabel, BorderLayout.EAST);

            rootPanel.add(topBar, BorderLayout.NORTH);
            rootPanel.add(scroll, BorderLayout.CENTER);
            rootPanel.add(botBar, BorderLayout.SOUTH);
        }

        private JButton compactBtn(String text, Color bg) {
            JButton b = new JButton(text);
            b.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 10));
            b.setBackground(bg);
            b.setForeground(Color.WHITE);
            b.setFocusPainted(false);
            b.setBorder(new CompoundBorder(
                new MatteBorder(1, 1, 1, 1, BORDER_COLOR),
                new EmptyBorder(2, 6, 2, 6)
            ));
            return b;
        }

        private void runCorsProbe() {
            if (currentRequestResponse == null) return;
            HttpExchange ex = adapter.toExchange(currentRequestResponse, "RESPONSE_EDITOR");
            engine.activeVerifier().triggerManualProbe("CORS", ex, engine);
            statusMsgLabel.setText("Dispatched CORS Probe...");
            api.logging().logToOutput("[RoleTrace] Dispatched manual CORS probe from Response Editor: " + ex.path());
        }

        private void copyResponseBody() {
            if (currentHttpResponse == null) return;
            String body = currentHttpResponse.bodyToString();
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(body != null ? body : ""), null);
            statusMsgLabel.setText("Response body copied!");
        }

        private void copyBountyReport() {
            if (currentRequestResponse == null) return;
            HttpExchange ex = adapter.toExchange(currentRequestResponse, "RESPONSE_EDITOR");
            StringBuilder sb = new StringBuilder();
            sb.append("# Vulnerability Report: Leaked Sensitive Information / Misconfiguration\n\n");
            sb.append("## Target Endpoint\n");
            sb.append("- **Host:** `").append(ex.host()).append("`\n");
            sb.append("- **Path:** `").append(ex.path()).append("`\n");
            sb.append("- **Status Code:** ").append(ex.statusCode()).append("\n\n");
            sb.append("## Reproduction cURL\n");
            sb.append("```bash\n").append(ex.toCurl()).append("\n```\n\n");
            sb.append("## Evidence Captured in Response\n");
            sb.append("```\n").append(ex.responseBody() != null && ex.responseBody().length() > 500
                    ? ex.responseBody().substring(0, 500) + "\n...[truncated]" : ex.responseBody()).append("\n```\n");
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(sb.toString()), null);
            statusMsgLabel.setText("Bug Bounty Markdown copied!");
        }

        @Override
        public HttpResponse getResponse() {
            return currentHttpResponse;
        }

        @Override
        public void setRequestResponse(HttpRequestResponse requestResponse) {
            this.currentRequestResponse = requestResponse;
            this.currentHttpResponse = (requestResponse != null) ? requestResponse.response() : null;
            updateAnalysis();
        }

        private void updateAnalysis() {
            if (currentRequestResponse == null || currentHttpResponse == null) {
                statusBadge.setText("Status: -");
                errorDisambig.setText("Type: -");
                secretsBadge.setText("Secrets: None");
                analysisArea.setText("No HTTP Response selected.");
                return;
            }

            HttpExchange ex = adapter.toExchange(currentRequestResponse, "RESPONSE_EDITOR");
            statusBadge.setText("Status: " + ex.statusCode());

            boolean isSoftError = TrafficInterpreter.isApplicationError(ex);
            if (isSoftError) {
                errorDisambig.setText("Type: [Soft 200 Error / Access Denied]");
                errorDisambig.setForeground(new Color(0xEB, 0x98, 0x4E));
            } else if (ex.statusCode() >= 200 && ex.statusCode() < 300) {
                errorDisambig.setText("Type: [Clean 200 OK — Data Returned]");
                errorDisambig.setForeground(GREEN);
            } else {
                errorDisambig.setText("Type: [HTTP " + ex.statusCode() + "]");
                errorDisambig.setForeground(TEXT_COLOR);
            }

            List<FileFinding> fileFindings = engine.fileAnalyzer().analyze(ex);
            if (!fileFindings.isEmpty()) {
                secretsBadge.setText("Secrets: " + fileFindings.size() + " DETECTED");
                secretsBadge.setForeground(RED);
            } else {
                secretsBadge.setText("Secrets: Clean");
                secretsBadge.setForeground(GREEN);
            }

            StringBuilder sb = new StringBuilder();
            sb.append("================================================================================\n");
            sb.append("                       RoleTrace RESPONSE DEEP INTELLIGENCE                     \n");
            sb.append("================================================================================\n\n");
            sb.append("HTTP Status Code   : ").append(ex.statusCode()).append("\n");
            sb.append("Application Error  : ").append(isSoftError ? "YES (Application-level rejection masked as HTTP 200)" : "NO (Authentic business logic data)").append("\n");
            sb.append("Content-Length     : ").append(ex.responseBody() != null ? ex.responseBody().length() : 0).append(" bytes\n\n");

            sb.append("--- Static Code & Secret Analysis (FileAnalyzerEngine) ---\n");
            if (!fileFindings.isEmpty()) {
                for (FileFinding ff : fileFindings) {
                    sb.append("• [").append(ff.severity().name()).append("] ").append(ff.title()).append("\n");
                    sb.append("  Snippet : ").append(ff.matchedSnippet()).append("\n");
                    sb.append("  Category: ").append(ff.bugClass()).append(" | Confidence: ").append(ff.confidence()).append("\n\n");
                }
            } else {
                sb.append("• Clean response: No hardcoded API keys, leaked OTPs, or client-side bypasses detected.\n\n");
            }

            sb.append("--- Set-Cookie & Issued Session Artifacts ---\n");
            String setCookie = ex.responseHeader("Set-Cookie");
            if (setCookie != null && !setCookie.isBlank()) {
                sb.append("• Set-Cookie: ").append(setCookie).append("\n");
            } else {
                sb.append("• No Set-Cookie headers in this response.\n");
            }

            sb.append("\n--- CORS Security Headers ---\n");
            String acao = ex.responseHeader("Access-Control-Allow-Origin");
            String acac = ex.responseHeader("Access-Control-Allow-Credentials");
            sb.append("• Access-Control-Allow-Origin      : ").append(acao != null ? acao : "[Not Set]").append("\n");
            sb.append("• Access-Control-Allow-Credentials : ").append(acac != null ? acac : "[Not Set]").append("\n");
            if ("*".equals(acao) && "true".equalsIgnoreCase(acac)) {
                sb.append("  [!] CRITICAL: Wildcard CORS with credentials enabled!\n");
            } else if ("null".equalsIgnoreCase(acao) && "true".equalsIgnoreCase(acac)) {
                sb.append("  [!] CRITICAL: Null origin trusted with credentials enabled!\n");
            }

            analysisArea.setText(sb.toString());
            analysisArea.setCaretPosition(0);
        }

        @Override
        public boolean isEnabledFor(HttpRequestResponse requestResponse) {
            return requestResponse != null && requestResponse.response() != null;
        }

        @Override
        public String caption() {
            return "RoleTrace";
        }

        @Override
        public Component uiComponent() {
            return rootPanel;
        }

        @Override
        public Selection selectedData() {
            return null;
        }

        @Override
        public boolean isModified() {
            return false;
        }
    }
}
