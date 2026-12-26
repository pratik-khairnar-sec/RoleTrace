package com.roletrace.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.Selection;
import burp.api.montoya.ui.editor.extension.EditorCreationContext;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpRequestEditor;
import burp.api.montoya.ui.editor.extension.HttpRequestEditorProvider;
import com.roletrace.core.RoleTraceEngine;
import com.roletrace.core.model.AuthEvent;
import com.roletrace.core.model.HttpExchange;

import javax.swing.*;
import javax.swing.border.CompoundBorder;
import javax.swing.border.EmptyBorder;
import javax.swing.border.MatteBorder;
import java.awt.*;
import java.awt.datatransfer.StringSelection;

/**
 * Native Burp Suite HTTP Request Editor Tab Provider for RoleTrace.
 *
 * <p>Registers an official {@code [RoleTrace]} tab directly inside Burp Suite's native
 * HTTP Request Viewer across Proxy, Logger, Repeater, Intruder, and Target SiteMap.</p>
 */
public final class RoleTraceHttpRequestEditorProvider implements HttpRequestEditorProvider {

    private final MontoyaApi            api;
    private final RoleTraceEngine       engine;
    private final MontoyaTrafficAdapter adapter;

    public RoleTraceHttpRequestEditorProvider(MontoyaApi api, RoleTraceEngine engine, MontoyaTrafficAdapter adapter) {
        this.api = api;
        this.engine = engine;
        this.adapter = adapter;
    }

    @Override
    public ExtensionProvidedHttpRequestEditor provideHttpRequestEditor(EditorCreationContext creationContext) {
        return new RoleTraceHttpRequestEditor(api, engine, adapter);
    }

    private static final class RoleTraceHttpRequestEditor implements ExtensionProvidedHttpRequestEditor {

        private final MontoyaApi            api;
        private final RoleTraceEngine       engine;
        private final MontoyaTrafficAdapter adapter;

        private HttpRequestResponse currentRequestResponse;
        private HttpRequest         currentHttpRequest;

        private final JPanel    rootPanel       = new JPanel(new BorderLayout());
        private final JLabel    actorBadge      = new JLabel("Actor: unattributed");
        private final JLabel    stateBadge      = new JLabel("State: ANONYMOUS");
        private final JLabel    routeLabel      = new JLabel("Route: -");
        private final JTextArea analysisArea    = new JTextArea();
        private final JLabel    statusMsgLabel  = new JLabel("Ready");

        private static final Color BG_DARK      = new Color(0x2B, 0x2B, 0x2B);
        private static final Color BG_HEADER    = new Color(0x31, 0x33, 0x35);
        private static final Color BORDER_COLOR = new Color(0x3C, 0x3F, 0x41);
        private static final Color TEXT_COLOR   = new Color(0xDF, 0xE1, 0xE5);
        private static final Color ORANGE       = new Color(0xFF, 0x66, 0x33);
        private static final Color GREEN        = new Color(0x2E, 0xCC, 0x71);

        RoleTraceHttpRequestEditor(MontoyaApi api, RoleTraceEngine engine, MontoyaTrafficAdapter adapter) {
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

            actorBadge.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 11));
            actorBadge.setForeground(GREEN);

            stateBadge.setFont(new Font(Font.SANS_SERIF, Font.PLAIN, 11));
            stateBadge.setForeground(TEXT_COLOR);

            routeLabel.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
            routeLabel.setForeground(new Color(0x5D, 0xAD, 0xE2));

            leftMeta.add(brand);
            leftMeta.add(new JSeparator(SwingConstants.VERTICAL));
            leftMeta.add(actorBadge);
            leftMeta.add(stateBadge);
            leftMeta.add(routeLabel);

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

            JButton btnIdor = compactBtn("Run IDOR Probe", ORANGE);
            btnIdor.addActionListener(e -> runManualProbe("IDOR"));

            JButton btnJwt = compactBtn("Run JWT None Probe", new Color(0x3C, 0x3F, 0x41));
            btnJwt.addActionListener(e -> runManualProbe("JWT"));

            JButton btnAlice = compactBtn("Tag as Alice", new Color(0x3C, 0x3F, 0x41));
            btnAlice.addActionListener(e -> tagActor("Alice"));

            JButton btnBob = compactBtn("Tag as Bob", new Color(0x3C, 0x3F, 0x41));
            btnBob.addActionListener(e -> tagActor("Bob"));

            JButton btnCurl = compactBtn("Copy cURL", new Color(0x3C, 0x3F, 0x41));
            btnCurl.addActionListener(e -> copyCurl());

            actionButtons.add(btnIdor);
            actionButtons.add(btnJwt);
            actionButtons.add(btnAlice);
            actionButtons.add(btnBob);
            actionButtons.add(btnCurl);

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

        private void runManualProbe(String type) {
            if (currentRequestResponse == null) return;
            HttpExchange ex = adapter.toExchange(currentRequestResponse, "REQUEST_EDITOR");
            engine.activeVerifier().triggerManualProbe(type, ex, engine);
            statusMsgLabel.setText("Dispatched " + type + " Probe...");
            api.logging().logToOutput("[RoleTrace] Dispatched manual " + type + " probe from Request Editor: " + ex.path());
        }

        private void tagActor(String name) {
            if (currentRequestResponse == null) return;
            HttpExchange ex = adapter.toExchange(currentRequestResponse, "REQUEST_EDITOR");
            engine.trafficInterpreter().registerActorAliasForExchange(ex, name);
            engine.activeVerifier().idorProbe().recordActorCredentials(name, ex);
            actorBadge.setText("Actor: " + name);
            statusMsgLabel.setText("Tagged as " + name);
            api.logging().logToOutput("[RoleTrace] Session tagged as Actor '" + name + "' for " + ex.path());
            updateAnalysis();
        }

        private void copyCurl() {
            if (currentRequestResponse == null) return;
            HttpExchange ex = adapter.toExchange(currentRequestResponse, "REQUEST_EDITOR");
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(ex.toCurl()), null);
            statusMsgLabel.setText("cURL copied to clipboard!");
        }

        @Override
        public HttpRequest getRequest() {
            return currentHttpRequest;
        }

        @Override
        public void setRequestResponse(HttpRequestResponse requestResponse) {
            this.currentRequestResponse = requestResponse;
            this.currentHttpRequest = (requestResponse != null) ? requestResponse.request() : null;
            updateAnalysis();
        }

        private void updateAnalysis() {
            if (currentRequestResponse == null || currentHttpRequest == null) {
                actorBadge.setText("Actor: unattributed");
                stateBadge.setText("State: -");
                routeLabel.setText("Route: -");
                analysisArea.setText("No HTTP Request selected.");
                return;
            }

            HttpExchange ex = adapter.toExchange(currentRequestResponse, "REQUEST_EDITOR");
            String actor = engine.trafficInterpreter().resolveActorId(ex);
            actorBadge.setText("Actor: " + actor);
            routeLabel.setText(ex.method() + " " + ex.path());

            AuthEvent event = engine.trafficInterpreter().interpret(ex);
            stateBadge.setText("State: " + (event != null ? event.resultingState().name() : "ANONYMOUS"));

            StringBuilder sb = new StringBuilder();
            sb.append("================================================================================\n");
            sb.append("                       RoleTrace REQUEST DEEP INTELLIGENCE                      \n");
            sb.append("================================================================================\n\n");
            sb.append("Target Host        : ").append(ex.host()).append("\n");
            sb.append("Method & Endpoint  : ").append(ex.method()).append(" ").append(ex.path()).append("\n");
            sb.append("Resolved Actor     : ").append(actor).append("\n");
            sb.append("Identity State     : ").append(event != null ? event.resultingState().name() : "ANONYMOUS").append("\n");
            sb.append("Auth Event Type    : ").append(event != null ? event.type().name() : "UNATTRIBUTED").append("\n\n");

            sb.append("--- Extracted Tokens & Session Credentials ---\n");
            String authHeader = ex.requestHeader("Authorization");
            if (authHeader != null) {
                sb.append("• Authorization Header: ").append(authHeader.length() > 50 ? authHeader.substring(0, 50) + "..." : authHeader).append("\n");
            }
            String cookieHeader = ex.requestHeader("Cookie");
            if (cookieHeader != null) {
                sb.append("• Cookie Header       : ").append(cookieHeader.length() > 60 ? cookieHeader.substring(0, 60) + "..." : cookieHeader).append("\n");
            }
            if (authHeader == null && cookieHeader == null) {
                sb.append("• No session credentials present (Unauthenticated request)\n");
            }

            sb.append("\n--- Target Resource Identifiers (IDOR / BOLA Analysis) ---\n");
            java.util.List<com.roletrace.util.ResourceExtractor.ExtractedResource> resources =
                    com.roletrace.util.ResourceExtractor.extract(ex);
            if (!resources.isEmpty()) {
                for (com.roletrace.util.ResourceExtractor.ExtractedResource r : resources) {
                    sb.append("• Route: ").append(r.routeFamily())
                      .append(" | Source: ").append(r.source())
                      .append(" | IDs: ").append(r.identifiers()).append("\n");
                }
                sb.append("  [!] Object ID detected. Click 'Run IDOR Probe' to execute 3-way differential check.\n");
            } else {
                sb.append("• No numeric or UUID object parameters detected in path.\n");
            }

            sb.append("\n--- Reproduction Kali cURL Command ---\n");
            sb.append(ex.toCurl()).append("\n");

            analysisArea.setText(sb.toString());
            analysisArea.setCaretPosition(0);
        }

        @Override
        public boolean isEnabledFor(HttpRequestResponse requestResponse) {
            return requestResponse != null && requestResponse.request() != null;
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
