package com.roletrace.ui;

import com.roletrace.burp.RoleTraceExtension;
import com.roletrace.core.RoleTraceEngine;
import com.roletrace.core.model.Finding;
import com.roletrace.core.model.Severity;
import com.roletrace.enterprise.*;

import javax.swing.*;
import javax.swing.border.CompoundBorder;
import javax.swing.border.EmptyBorder;
import javax.swing.border.LineBorder;
import javax.swing.border.MatteBorder;
import java.awt.*;
import java.awt.datatransfer.StringSelection;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Instant;
import java.time.LocalDate;
import java.util.*;
import java.util.List;
import java.util.function.Supplier;

/**
 * Clean Pure-White Enterprise Hub workspace integrating all 20 company-ready governance,
 * compliance, export, coverage, SLA, baseline-diff, and CI/CD release-gate modules.
 */
public final class EnterpriseHubPanel {

    private final RoleTraceEngine engine;
    private final Supplier<List<Finding>> findingsSupplier;
    private final JPanel root = new JPanel(new BorderLayout(0, 12));

    private final JLabel gradeVal = new JLabel("A");
    private final JLabel riskVal = new JLabel("0.0");
    private final JLabel gateVal = new JLabel("PASS");
    private final JLabel slaVal = new JLabel("0");
    private final JLabel routesVal = new JLabel("0");
    private final JLabel auditVal = new JLabel("OK");
    private final JTextArea previewArea = new JTextArea();
    private final JComboBox<RiskScoringEngine.AssetCriticality> tierCombo =
        new JComboBox<>(RiskScoringEngine.AssetCriticality.values());
    private final JComboBox<RemediationPlaybook.Stack> stackCombo =
        new JComboBox<>(RemediationPlaybook.Stack.values());

    private Set<String> baselineSnapshot = Collections.emptySet();

    public EnterpriseHubPanel(RoleTraceEngine engine, Supplier<List<Finding>> findingsSupplier) {
        this.engine = engine;
        this.findingsSupplier = findingsSupplier;
        build();
        refresh();
    }

    public JComponent component() { return root; }

    private void build() {
        root.setBackground(RoleTraceTheme.BG);
        root.setBorder(new EmptyBorder(14, 16, 14, 16));

        // Top KPI strip (pure white cards, crisp 1px borders)
        JPanel kpiGrid = new JPanel(new GridLayout(1, 6, 10, 0));
        kpiGrid.setOpaque(false);
        kpiGrid.add(kpiCard("POSTURE GRADE", gradeVal, RoleTraceTheme.PRIMARY));
        kpiGrid.add(kpiCard("RISK SCORE", riskVal, RoleTraceTheme.ACCENT_BLUE));
        kpiGrid.add(kpiCard("RELEASE GATE", gateVal, RoleTraceTheme.OK_GREEN));
        kpiGrid.add(kpiCard("SLA BREACHES", slaVal, RoleTraceTheme.SEV_CRITICAL));
        kpiGrid.add(kpiCard("API ROUTES", routesVal, RoleTraceTheme.TEXT));
        kpiGrid.add(kpiCard("AUDIT CHAIN", auditVal, RoleTraceTheme.OK_GREEN));

        // Action toolbar
        JPanel actions = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 6));
        actions.setBackground(RoleTraceTheme.SURFACE);
        actions.setBorder(new CompoundBorder(
            new LineBorder(RoleTraceTheme.BORDER, 1, true),
            new EmptyBorder(4, 8, 4, 8)
        ));

        tierCombo.setSelectedItem(RiskScoringEngine.AssetCriticality.TIER_2_PRODUCTION);
        tierCombo.addActionListener(e -> refresh());
        stackCombo.addActionListener(e -> showPlaybook());

        actions.add(label("Asset:"));
        actions.add(tierCombo);
        actions.add(button("Refresh", false, e -> refresh()));
        actions.add(button("Executive Summary", true, e -> showExecutiveSummary()));
        actions.add(button("Compliance Map", false, e -> showCompliance()));
        actions.add(button("Remediation", false, e -> showPlaybook()));
        actions.add(label("Stack:"));
        actions.add(stackCombo);

        JPanel exports = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 6));
        exports.setBackground(RoleTraceTheme.BG);
        exports.add(button("Export SARIF 2.1.0", false, e -> saveOrPreview("roletrace-findings.sarif",
            SarifExporter.export(current(), RoleTraceExtension.VERSION, true))));
        exports.add(button("Export CSV (Safe)", false, e -> saveOrPreview("roletrace-findings.csv",
            CsvExporter.export(current(), true))));
        exports.add(button("Export JUnit XML", false, e -> saveOrPreview("roletrace-junit.xml",
            JUnitXmlExporter.export(current(), Severity.HIGH))));
        exports.add(button("Jira JSON", false, e -> previewJira()));
        exports.add(button("DefectDojo JSON", false, e -> preview("DefectDojo Import JSON",
            DefectDojoPayloadBuilder.export(current()))));
        exports.add(button("Slack Block Kit", false, e -> previewSlack()));
        exports.add(button("Snapshot Baseline", false, e -> snapshotBaseline()));
        exports.add(button("Baseline Diff", false, e -> showBaselineDiff()));
        exports.add(button("OpenAPI Gap", false, e -> runOpenApiGap()));
        exports.add(button("Verify Audit Log", false, e -> showAuditLog()));
        exports.add(button("Copy Output", false, e -> copyPreview()));

        JPanel topStack = new JPanel(new BorderLayout(0, 8));
        topStack.setOpaque(false);
        topStack.add(kpiGrid, BorderLayout.NORTH);
        topStack.add(actions, BorderLayout.CENTER);
        topStack.add(exports, BorderLayout.SOUTH);

        previewArea.setFont(RoleTraceTheme.FONT_MONO);
        previewArea.setEditable(false);
        previewArea.setBackground(RoleTraceTheme.BG);
        previewArea.setForeground(RoleTraceTheme.TEXT);
        previewArea.setBorder(new EmptyBorder(12, 14, 12, 14));
        previewArea.setLineWrap(true);
        previewArea.setWrapStyleWord(true);

        JScrollPane sp = new JScrollPane(previewArea);
        sp.setBorder(new LineBorder(RoleTraceTheme.BORDER, 1, true));
        sp.getViewport().setBackground(RoleTraceTheme.BG);

        root.add(topStack, BorderLayout.NORTH);
        root.add(sp, BorderLayout.CENTER);
    }

    public void refresh() {
        List<Finding> list = FindingDeduplicator.deduplicate(current());
        RiskScoringEngine.AssetCriticality tier = (RiskScoringEngine.AssetCriticality) tierCombo.getSelectedItem();
        if (tier == null) tier = RiskScoringEngine.AssetCriticality.TIER_2_PRODUCTION;
        double score = RiskScoringEngine.portfolioRiskScore(list, tier);
        String grade = RiskScoringEngine.postureGrade(score);
        long breaches = engine.slaTracker().countBreaches(list, Instant.now());
        SecurityReleaseGate.GateDecision gate = SecurityReleaseGate.evaluate(
            list, SecurityReleaseGate.Policy.balanced(), engine.slaTracker(), engine.suppressionEngine(), LocalDate.now()
        );
        boolean chainOk = engine.auditLogger().verifyChain();

        gradeVal.setText(grade);
        riskVal.setText(String.format(Locale.ROOT, "%.1f", score));
        gateVal.setText(gate.verdict().name());
        gateVal.setForeground(switch (gate.verdict()) {
            case PASS -> RoleTraceTheme.OK_GREEN;
            case WARN -> RoleTraceTheme.SEV_MEDIUM;
            case FAIL -> RoleTraceTheme.SEV_CRITICAL;
        });
        slaVal.setText(String.valueOf(breaches));
        slaVal.setForeground(breaches > 0 ? RoleTraceTheme.SEV_CRITICAL : RoleTraceTheme.OK_GREEN);
        routesVal.setText(String.valueOf(engine.coverageTracker().uniqueRouteCount()));
        auditVal.setText(chainOk ? "VERIFIED" : "BROKEN");
        auditVal.setForeground(chainOk ? RoleTraceTheme.OK_GREEN : RoleTraceTheme.SEV_CRITICAL);

        if (previewArea.getText().isBlank()) {
            showExecutiveSummary();
        }
    }

    private void showExecutiveSummary() {
        RiskScoringEngine.AssetCriticality tier = (RiskScoringEngine.AssetCriticality) tierCombo.getSelectedItem();
        String md = ExecutiveSummaryBuilder.buildMarkdown(current(), tier, engine.slaTracker(), engine.coverageTracker());
        preview("Executive Security Summary", md);
    }

    private void showCompliance() {
        List<Finding> list = FindingDeduplicator.deduplicate(current());
        Map<String, Integer> counts = ComplianceMapper.summarizeFrameworkHits(list);
        StringBuilder sb = new StringBuilder("COMPLIANCE CONTROL EXPOSURE (n=" + list.size() + " unique findings)\n\n");
        for (Map.Entry<String, Integer> e : counts.entrySet()) {
            sb.append(String.format(Locale.ROOT, "  %-14s : %d impacted%n", e.getKey(), e.getValue()));
        }
        sb.append("\nPer-finding mappings:\n");
        for (Finding f : list) {
            ComplianceMapper.ControlMapping m = ComplianceMapper.map(f);
            sb.append("- ").append(f.invariantId()).append(" (").append(f.cwe()).append(") => ")
              .append("SOC2=").append(m.soc2())
              .append(" | ISO27001=").append(m.iso27001())
              .append(" | PCI4=").append(m.pciDss4())
              .append(" | HIPAA=").append(m.hipaa())
              .append(" | NIST=").append(m.nist80053())
              .append(" | GDPR=").append(m.gdpr()).append('\n');
        }
        preview("Compliance Mapping", sb.toString());
    }

    private void showPlaybook() {
        List<Finding> list = FindingDeduplicator.deduplicate(current());
        RemediationPlaybook.Stack stack = (RemediationPlaybook.Stack) stackCombo.getSelectedItem();
        if (stack == null) stack = RemediationPlaybook.Stack.SPRING_JAVA;
        StringBuilder sb = new StringBuilder("REMEDIATION PLAYBOOK — " + stack + "\n\n");
        if (list.isEmpty()) {
            sb.append("IDOR / BOLA Sample:\n").append(RemediationPlaybook.snippet("CWE-639", stack)).append("\n\n");
            sb.append("JWT Sample:\n").append(RemediationPlaybook.snippet("CWE-347", stack)).append("\n");
        } else {
            for (Finding f : list) {
                sb.append("### ").append(f.title()).append(" (").append(f.cwe()).append(")\n")
                  .append(RemediationPlaybook.snippet(f.cwe() + " " + f.title(), stack)).append("\n\n");
            }
        }
        preview("Remediation Playbook", sb.toString());
    }

    private void previewJira() {
        List<Finding> list = current();
        if (list.isEmpty()) {
            preview("Jira REST v3 Payload", "No findings recorded yet.");
            return;
        }
        preview("Jira REST v3 Payload", JiraPayloadBuilder.buildIssueJson("SEC", list.get(0), engine.slaTracker()));
    }

    private void previewSlack() {
        List<Finding> list = current();
        if (list.isEmpty()) {
            preview("Slack Block Kit Payload", "No findings recorded yet.");
            return;
        }
        preview("Slack Block Kit Payload", SlackWebhookFormatter.toSlackBlockKit(list.get(0)));
    }

    private void snapshotBaseline() {
        baselineSnapshot = BaselineDiffEngine.snapshotFingerprints(current());
        engine.auditLogger().record("BASELINE_SNAPSHOT", "count=" + baselineSnapshot.size());
        preview("Baseline Snapshot Saved", "Captured " + baselineSnapshot.size() + " unique finding fingerprints for sprint regression diff.");
        refresh();
    }

    private void showBaselineDiff() {
        BaselineDiffEngine.DiffResult diff = BaselineDiffEngine.diff(baselineSnapshot, current());
        StringBuilder sb = new StringBuilder("BASELINE REGRESSION DIFF\n\n");
        sb.append("New findings        : ").append(diff.added().size()).append('\n');
        sb.append("Persistent findings : ").append(diff.persistent().size()).append('\n');
        sb.append("Resolved findings   : ").append(diff.resolvedFingerprints().size()).append("\n\n");
        for (Finding f : diff.added()) {
            sb.append("[NEW] ").append(f.severity()).append(" — ").append(f.title()).append('\n');
        }
        preview("Baseline Diff", sb.toString());
    }

    private void runOpenApiGap() {
        String spec = JOptionPane.showInputDialog(root, "Paste OpenAPI JSON snippet containing \"paths\":", "OpenAPI Shadow API Gap Check", JOptionPane.PLAIN_MESSAGE);
        if (spec == null || spec.isBlank()) return;
        OpenApiGapAnalyzer.GapReport gap = OpenApiGapAnalyzer.analyze(spec, engine.coverageTracker().observedRouteMethods());
        preview("OpenAPI Gap Report",
            "Documented routes : " + gap.documentedRoutes().size() + "\n"
            + "Spec coverage     : " + gap.testedPercent() + "%\n"
            + "Shadow APIs       : " + gap.shadowApis() + "\n"
            + "Untested routes   : " + gap.untestedRoutes() + "\n");
    }

    private void showAuditLog() {
        boolean ok = engine.auditLogger().verifyChain();
        preview("Tamper-Evident Audit Chain",
            "Integrity check: " + (ok ? "PASS (valid SHA-256 chain)" : "FAIL (tampering detected)") + "\n\n"
            + engine.auditLogger().toJsonl());
    }

    private void saveOrPreview(String defaultName, String content) {
        engine.auditLogger().record("EXPORT", "file=" + defaultName + " bytes=" + content.length());
        JFileChooser fc = new JFileChooser();
        fc.setSelectedFile(new File(defaultName));
        if (fc.showSaveDialog(root) == JFileChooser.APPROVE_OPTION) {
            try {
                Files.writeString(fc.getSelectedFile().toPath(), content, StandardCharsets.UTF_8);
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(root, "Failed to write file: " + ex.getMessage(), "Export Error", JOptionPane.ERROR_MESSAGE);
            }
        }
        preview(defaultName, content);
        refresh();
    }

    private void preview(String title, String text) {
        previewArea.setText(text);
        previewArea.setCaretPosition(0);
    }

    private void copyPreview() {
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(previewArea.getText()), null);
    }

    private List<Finding> current() {
        List<Finding> list = findingsSupplier.get();
        return list == null ? Collections.emptyList() : list;
    }

    private static JPanel kpiCard(String title, JLabel val, Color color) {
        JPanel card = new JPanel(new BorderLayout(0, 4));
        card.setBackground(RoleTraceTheme.SURFACE);
        card.setBorder(RoleTraceTheme.cardBorder(10, 12));
        JLabel t = new JLabel(title);
        t.setFont(RoleTraceTheme.FONT_HEADER);
        t.setForeground(RoleTraceTheme.MUTED);
        val.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 20));
        val.setForeground(color);
        card.add(t, BorderLayout.NORTH);
        card.add(val, BorderLayout.CENTER);
        return card;
    }

    private static JLabel label(String s) {
        JLabel l = new JLabel(s);
        l.setFont(RoleTraceTheme.FONT_HEADER);
        l.setForeground(RoleTraceTheme.TEXT_SUB);
        return l;
    }

    private static JButton button(String text, boolean primary, java.awt.event.ActionListener onClick) {
        JButton b = new JButton(text);
        b.setFont(RoleTraceTheme.FONT_LABEL);
        b.setFocusPainted(false);
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        if (primary) {
            b.setBackground(RoleTraceTheme.PRIMARY);
            b.setForeground(Color.WHITE);
            b.setBorder(new CompoundBorder(new LineBorder(RoleTraceTheme.PRIMARY, 1, true), new EmptyBorder(4, 10, 4, 10)));
        } else {
            b.setBackground(RoleTraceTheme.BG);
            b.setForeground(RoleTraceTheme.TEXT);
            b.setBorder(new CompoundBorder(new LineBorder(RoleTraceTheme.BORDER_STRONG, 1, true), new EmptyBorder(4, 10, 4, 10)));
        }
        b.addActionListener(onClick);
        return b;
    }
}
