package com.roletrace.ui;

import com.roletrace.analyzer.FileFinding;
import com.roletrace.burp.RoleTraceExtension;
import com.roletrace.burp.BurpActionHandler;
import com.roletrace.core.RoleTraceEngine;
import com.roletrace.core.EngineConfig;
import com.roletrace.core.model.Confidence;
import com.roletrace.core.model.Evidence;
import com.roletrace.core.model.Finding;
import com.roletrace.core.model.HttpExchange;
import com.roletrace.core.model.Severity;
import com.roletrace.correlator.AttackChain;
import com.roletrace.graph.FlowGraph;
import com.roletrace.notify.AlertConfig;
import com.roletrace.notify.TelegramAlertService;
import com.roletrace.prober.ActiveProbeResult;
import com.roletrace.report.ReportGenerator;

import javax.swing.*;
import javax.swing.border.*;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.*;
import java.awt.*;
import java.awt.datatransfer.StringSelection;
import java.awt.event.*;
import java.io.FileWriter;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * RoleTrace v3.0 Enterprise — Native Burp Suite Security Research Platform.
 *
 * <p>Engineered for elite application security engineers and bug bounty hunters:
 * <ul>
 *   <li><b>100% Native Burp Suite UI</b>: Uses dynamic FlatLaf theme tokens matching Burp Suite exactly.
 *       No broken emoji boxes, zero visual clutter, looks pre-installed in Burp Suite.</li>
 *   <li><b>Maximum Screen Real Estate</b>: Removed all oversized cards and multi-row bars from the findings
 *       view, maximizing vertical space for traffic inspection and analysis.</li>
 *   <li><b>Strict Zero False Positive</b>: Suppresses speculative noise; only flags mathematically confirmed
 *       flaws (3-Way Differential BOLA/IDOR, OTP Replays, Zombie Sessions, Validated Secrets).</li>
 *   <li><b>Instant 1-Click Bug Bounty Reports</b>: HackerOne/Bugcrowd submission-ready Markdown reports with
 *       CVSS v3.1 calculation, terminal Kali cURL commands, walkthroughs, and remediation.</li>
 *   <li><b>Streamlined 5-Workspace Architecture</b>: Eliminates tab clutter and horizontal scrolling.</li>
 * </ul>
 * </p>
 */
public final class RoleTraceTab {

    // ---- Clean Pure-White Enterprise Theme (WCAG AA contrast, zero dark leakage) ----
    private static final Color BURP_BG          = RoleTraceTheme.BG;
    private static final Color BURP_PANEL_BG    = RoleTraceTheme.SURFACE;
    private static final Color BURP_HEADER_BG   = RoleTraceTheme.SURFACE_ALT;
    private static final Color BURP_TABLE_BG    = RoleTraceTheme.BG;
    private static final Color BURP_INPUT_BG    = RoleTraceTheme.BG;
    private static final Color BURP_HOVER_BG    = RoleTraceTheme.SURFACE_ALT;
    private static final Color BURP_BORDER      = RoleTraceTheme.BORDER;
    private static final Color BURP_TEXT        = RoleTraceTheme.TEXT;
    private static final Color BURP_MUTED       = RoleTraceTheme.MUTED;
    private static final Color BURP_ORANGE      = RoleTraceTheme.PRIMARY;
    private static final Color BURP_SELECTION   = RoleTraceTheme.SELECTION;

    // Standard High-Contrast Severity Colors on Pure White
    private static final Color SEV_CRITICAL     = RoleTraceTheme.SEV_CRITICAL;
    private static final Color SEV_HIGH         = RoleTraceTheme.SEV_HIGH;
    private static final Color SEV_MEDIUM       = RoleTraceTheme.SEV_MEDIUM;
    private static final Color SEV_LOW          = RoleTraceTheme.SEV_LOW;
    private static final Color SEV_INFO         = RoleTraceTheme.SEV_INFO;

    private static final Font FONT_MONO   = new Font(Font.MONOSPACED, Font.PLAIN, 12);
    private static final Font FONT_LABEL  = new Font(Font.SANS_SERIF, Font.PLAIN, 12);
    private static final Font FONT_BOLD   = new Font(Font.SANS_SERIF, Font.BOLD, 12);
    private static final Font FONT_TITLE  = new Font(Font.SANS_SERIF, Font.BOLD, 13);
    private static final Font FONT_HEADER = new Font(Font.SANS_SERIF, Font.BOLD, 11);

    private static final DateTimeFormatter TS_FMT = DateTimeFormatter
        .ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    // ---- Bug Class Category Definitions (Clean plain text, zero emoji boxes) ----
    public enum BugCategory {
        ALL("All Findings", "Master aggregate feed of all authentication & authorization findings observed across proxy traffic."),
        IDOR("IDOR / BOLA", "Broken Object Level Authorization (OWASP API1:2023 | CWE-639) — Horizontal privilege escalation across tenants."),
        ACCESS("Access & BFLA", "Broken Function Level Authorization / BFLA (OWASP API5:2023 | CWE-285) — Vertical privilege escalation."),
        MASS("Mass Assignment", "Mass Assignment Privilege Escalation (OWASP API6:2023 | CWE-915) — Parameter injection & privilege tampering."),
        GRAPHQL("GraphQL", "GraphQL Security (OWASP API5:2023 | CWE-200) — Schema introspection exposure & field-level authorization."),
        OTP("OTP & 2FA", "One-Time Password & 2FA Flaws (OWASP A07:2021 | CWE-294/CWE-287) — Replay, client-trust bypass, and missing rate-limits."),
        SESSION("Session Security", "Session Management & Fixation (OWASP A07:2021 | CWE-384/CWE-613) — Token fixation, missing invalidation on logout."),
        RESET("Password Reset", "Password Reset Flaws (OWASP A07:2021 | CWE-640) — Token reuse, host-header poisoning, and recovery weakness."),
        JWT("JWT & Crypto", "JWT & Cryptographic Issues (OWASP A02:2021 | CWE-345) — None algorithm confusion, claim leaks, weak signatures.");

        private final String label;
        private final String description;

        BugCategory(String label, String description) {
            this.label = label;
            this.description = description;
        }

        public String label()       { return label; }
        public String description() { return description; }
    }

    // ---- Core State & Engines ----
    private final RoleTraceEngine             engine;
    private final BurpActionHandler           burpHandler;
    private final JPanel                      root                 = new JPanel(new BorderLayout());
    private final FindingsTableModel          findingsModel        = new FindingsTableModel();
    private final FileFindingsTableModel      fileFindingsModel    = new FileFindingsTableModel();
    private final DefaultTableModel           activeProbeModel     = createActiveProbeTableModel();
    private final List<ActiveProbeResult>     activeProbeResults   = new CopyOnWriteArrayList<>();

    // Findings Console State
    private JTable                            masterTable;
    private final JTextField                  masterSearchField    = new JTextField();
    private final JComboBox<String>           masterSevCombo       = new JComboBox<>(new String[]{"ALL SEVERITIES", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"});
    private final JTextArea                   masterRequestArea    = new JTextArea();
    private final JTextArea                   masterResponseArea   = new JTextArea();
    private final JTextArea                   masterPocArea        = new JTextArea();
    private final JTextArea                   masterBountyArea     = new JTextArea();
    private final JTextArea                   masterAdvisoryArea   = new JTextArea();
    private Finding                           currentMasterFinding;
    private BugCategory                       selectedPillCategory = BugCategory.ALL;
    private final Map<BugCategory, JButton>   pillButtons          = new HashMap<>();
    private List<Finding>                     allObservedFindings  = new ArrayList<>();

    // File & JS Logic Hunter State
    private JTable                            fileTable;
    private JTextArea                         fileRequestArea;
    private JTextArea                         fileResponseArea;
    private JTextArea                         filePocArea;
    private JTextArea                         fileCodeArea;
    private JTextArea                         fileBountyArea;
    private JTextArea                         fileDetailArea;
    private JLabel                            fileStatsBadge;
    private FileFinding                       currentFileFinding;

    // Active Verification Engine State
    private JTable                            activeProbeTable;
    private final JTextArea                   probeRequestArea     = new JTextArea();
    private final JTextArea                   probeResponseArea    = new JTextArea();
    private ActiveProbeResult                 currentProbeResult;

    // Additional Workspaces State
    private final JTextArea                   chainsArea           = new JTextArea();
    private final JLabel                      statusLabel          = new JLabel("Initialising RoleTrace Platform...");
    private final JLabel                      telegramStatus       = new JLabel("Telegram: Disabled");
    private final JLabel                      fpStatus             = new JLabel("Strict 0% FP: Active");
    private       JTabbedPane                 mainTabs;

    // Executive Dashboard (Tab 4) Metrics Labels
    private final JLabel                      statTotalVal         = new JLabel("0");
    private final JLabel                      statCritVal          = new JLabel("0");
    private final JLabel                      statHighVal          = new JLabel("0");
    private final JLabel                      statChainsVal        = new JLabel("0");
    private final JLabel                      statProbesVal        = new JLabel("0");
    private final JLabel                      statExploitsVal      = new JLabel("0");
    private final JLabel                      statActorsVal        = new JLabel("0");
    private final JLabel                      statTokensVal        = new JLabel("0");

    // Telegram Settings State
    private JTextField                        tokenField;
    private JTextField                        chatField;
    private JComboBox<String>                 minSevCombo;
    private JCheckBox                         evidenceCheck;
    private JCheckBox                         enableCheck;
    private JLabel                            testResultLabel;

    // Background UI throttler / coalescer
    private final java.util.concurrent.atomic.AtomicBoolean isUiUpdatePending = new java.util.concurrent.atomic.AtomicBoolean(false);
    private final java.util.concurrent.ScheduledExecutorService uiWorkerPool = java.util.concurrent.Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "roletrace-ui-worker");
        t.setDaemon(true);
        return t;
    });
    private volatile List<Finding> latestFindingsBuffer = null;
    private volatile int cachedAttackChainsCount = 0;

    public RoleTraceTab(RoleTraceEngine engine) {
        this(engine, null);
    }

    public RoleTraceTab(RoleTraceEngine engine, BurpActionHandler burpHandler) {
        this.engine = engine;
        this.burpHandler = burpHandler;
        buildUi();

        engine.onFindings(this::scheduleCoalescedUiRefresh);

        engine.fileAnalyzer().addListener(ff ->
            SwingUtilities.invokeLater(() -> onNewFileFinding(ff)));

        engine.activeVerifier().onProbeResult(result ->
            SwingUtilities.invokeLater(() -> onNewProbeResult(result)));

        updateTelegramStatus();
    }

    public Component component() { return root; }

    // =========================================================================
    // UI Construction
    // =========================================================================

    private void buildUi() {
        root.setBackground(BURP_BG);
        root.setBorder(BorderFactory.createEmptyBorder());

        mainTabs = buildMainTabs();

        root.add(buildHeader(),    BorderLayout.NORTH);
        root.add(mainTabs,         BorderLayout.CENTER);
        root.add(buildStatusBar(), BorderLayout.SOUTH);
        RoleTraceTheme.applyWhiteThemeTree(root);
    }

    private JPanel buildHeader() {
        JPanel header = new JPanel(new BorderLayout());
        header.setBackground(BURP_PANEL_BG);
        header.setBorder(new CompoundBorder(
            new MatteBorder(0, 0, 1, 0, BURP_BORDER),
            new EmptyBorder(4, 12, 4, 12)
        ));

        // Left: Clean branding + Zero-FP Toggle + In-Scope Toggle
        JPanel left = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 0));
        left.setOpaque(false);

        JLabel brand = new JLabel("RoleTrace");
        brand.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 14));
        brand.setForeground(BURP_ORANGE);

        JLabel versionBadge = new JLabel("v" + RoleTraceExtension.VERSION);
        versionBadge.setFont(FONT_HEADER);
        versionBadge.setForeground(BURP_MUTED);

        JCheckBox zeroFpCheck = new JCheckBox("Strict 0% False Positive", EngineConfig.isStrictZeroFalsePositiveMode());
        zeroFpCheck.setFont(FONT_LABEL);
        zeroFpCheck.setForeground(EngineConfig.isStrictZeroFalsePositiveMode() ? RoleTraceTheme.OK_GREEN : BURP_MUTED);
        zeroFpCheck.setOpaque(false);
        zeroFpCheck.setFocusPainted(false);
        zeroFpCheck.setToolTipText("Strict Zero False Positive Mode: Only reports confirmed vulnerabilities and suppresses speculative heuristics.");
        zeroFpCheck.addActionListener(e -> {
            boolean strict = zeroFpCheck.isSelected();
            EngineConfig.setStrictZeroFalsePositiveMode(strict);
            zeroFpCheck.setForeground(strict ? RoleTraceTheme.OK_GREEN : BURP_MUTED);
            fpStatus.setText(strict ? "Strict 0% FP: Active" : "FP Mode: Permissive");
            fpStatus.setForeground(strict ? RoleTraceTheme.OK_GREEN : BURP_ORANGE);
            statusLabel.setText(strict ? "Strict Zero False Positive Engine active (100% Confirmed Primitives)" : "Permissive Mode active (including speculative heuristics)");
            rescan();
        });

        JCheckBox inScopeCheck = new JCheckBox("In-Scope Only", EngineConfig.isInScopeOnly());
        inScopeCheck.setFont(FONT_LABEL);
        inScopeCheck.setForeground(BURP_TEXT);
        inScopeCheck.setOpaque(false);
        inScopeCheck.setFocusPainted(false);
        inScopeCheck.setToolTipText("When checked, only analyzes traffic matching Burp Suite target scope.");
        inScopeCheck.addActionListener(e -> {
            EngineConfig.setInScopeOnly(inScopeCheck.isSelected());
            statusLabel.setText(inScopeCheck.isSelected() ? "Scope filter: Only analyzing In-Scope targets" : "Scope filter: Analyzing all traffic");
        });

        left.add(brand);
        left.add(versionBadge);
        left.add(new JSeparator(SwingConstants.VERTICAL));
        left.add(zeroFpCheck);
        left.add(inScopeCheck);

        // Right: Fast native actions
        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        right.setOpaque(false);

        JButton scanBtn = burpButton("Scan Now", BURP_ORANGE);
        scanBtn.setToolTipText("Re-evaluate all invariants across observed traffic immediately");
        scanBtn.addActionListener(e -> rescan());

        JButton exportBtn = burpButton("Export Report ▾", BURP_INPUT_BG);
        JPopupMenu exportMenu = new JPopupMenu();
        exportMenu.setBackground(BURP_PANEL_BG);
        exportMenu.setBorder(new LineBorder(BURP_BORDER, 1));
        JMenuItem itemHtml = styledMenuItem("Export HTML Audit Report");
        JMenuItem itemMd   = styledMenuItem("Export Markdown Report (.md)");
        JMenuItem itemJson = styledMenuItem("Export Findings JSON (.json)");
        itemHtml.addActionListener(e -> exportHtmlReport());
        itemMd.addActionListener(e -> exportMarkdownReport());
        itemJson.addActionListener(e -> exportJsonReport());
        exportMenu.add(itemHtml);
        exportMenu.add(itemMd);
        exportMenu.add(itemJson);
        exportBtn.addActionListener(e -> exportMenu.show(exportBtn, 0, exportBtn.getHeight() + 2));

        JButton tgBtn = burpButton("Telegram", BURP_INPUT_BG);
        tgBtn.setToolTipText("Dispatch full audit report to configured Telegram chat");
        tgBtn.addActionListener(e -> dispatchFullTelegramReport());

        JButton clearBtn = burpButton("Clear", BURP_INPUT_BG);
        clearBtn.setToolTipText("Clear all observed findings and reset state machines");
        clearBtn.addActionListener(e -> clearAll());

        right.add(scanBtn);
        right.add(exportBtn);
        right.add(tgBtn);
        right.add(clearBtn);

        header.add(left,  BorderLayout.WEST);
        header.add(right, BorderLayout.EAST);
        return header;
    }

    private JTabbedPane buildMainTabs() {
        JTabbedPane tabs = new JTabbedPane();
        tabs.setBackground(BURP_BG);
        tabs.setForeground(BURP_TEXT);
        tabs.setFont(FONT_BOLD);
        tabs.setTabLayoutPolicy(JTabbedPane.SCROLL_TAB_LAYOUT);

        EnterpriseHubPanel enterpriseHub = new EnterpriseHubPanel(engine, this::currentFindings);
        tabs.addTab("Findings (0)",                  buildMasterFindingsPanel());
        tabs.addTab("Secrets & Client Hunter (0)",   buildFileAnalyzerPanel());
        tabs.addTab("Active Verifier",               buildActiveVerifierPanel());
        tabs.addTab("Attack Chains (0)",             buildChainsPanel());
        tabs.addTab("Enterprise Hub (20 Modules)",   enterpriseHub.component());
        tabs.addTab("Dashboard & Settings",          buildExecutiveDashboardPanel());
        tabs.addChangeListener(e -> {
            if (tabs.getSelectedComponent() == enterpriseHub.component()) enterpriseHub.refresh();
        });

        return tabs;
    }

    // =========================================================================
    // Tab 0: Findings Console (Native Burp Table + Split Inspector)
    // =========================================================================

    private JPanel buildMasterFindingsPanel() {
        JPanel panel = new JPanel(new BorderLayout());
        panel.setBackground(BURP_BG);

        // Compact Filter Bar (Height: ~28px)
        JPanel filterBar = new JPanel(new BorderLayout(8, 0));
        filterBar.setBackground(BURP_PANEL_BG);
        filterBar.setBorder(new CompoundBorder(
            new MatteBorder(0, 0, 1, 0, BURP_BORDER),
            new EmptyBorder(3, 8, 3, 8)
        ));

        // Left: Clean category buttons
        JPanel catBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        catBar.setOpaque(false);

        JLabel filterLbl = new JLabel("Filter:");
        filterLbl.setFont(FONT_HEADER);
        filterLbl.setForeground(BURP_MUTED);
        catBar.add(filterLbl);

        for (BugCategory cat : BugCategory.values()) {
            JButton btn = createCategoryPillButton(cat);
            pillButtons.put(cat, btn);
            catBar.add(btn);
        }

        // Right: Severity combo + Search Box + Reset
        JPanel searchBox = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        searchBox.setOpaque(false);

        masterSevCombo.setBackground(BURP_INPUT_BG);
        masterSevCombo.setForeground(BURP_TEXT);
        masterSevCombo.setFont(FONT_LABEL);
        masterSevCombo.setFocusable(false);
        masterSevCombo.addActionListener(e -> applyMasterFilters());

        masterSearchField.setPreferredSize(new Dimension(200, 24));
        masterSearchField.setBackground(BURP_INPUT_BG);
        masterSearchField.setForeground(BURP_TEXT);
        masterSearchField.setCaretColor(BURP_TEXT);
        masterSearchField.setFont(FONT_LABEL);
        masterSearchField.setBorder(new CompoundBorder(
            new LineBorder(BURP_BORDER, 1),
            new EmptyBorder(2, 6, 2, 6)
        ));
        masterSearchField.putClientProperty("JTextField.placeholderText", "Search host, path, issue...");
        masterSearchField.getDocument().addDocumentListener(new DocumentListener() {
            @Override public void insertUpdate(DocumentEvent e) { applyMasterFilters(); }
            @Override public void removeUpdate(DocumentEvent e) { applyMasterFilters(); }
            @Override public void changedUpdate(DocumentEvent e) { applyMasterFilters(); }
        });

        JButton resetBtn = burpButton("Reset", BURP_INPUT_BG);
        resetBtn.addActionListener(e -> {
            selectedPillCategory = BugCategory.ALL;
            updateCategoryPillStyles();
            masterSevCombo.setSelectedIndex(0);
            masterSearchField.setText("");
            applyMasterFilters();
        });

        searchBox.add(masterSevCombo);
        searchBox.add(masterSearchField);
        searchBox.add(resetBtn);

        filterBar.add(catBar,    BorderLayout.WEST);
        filterBar.add(searchBox, BorderLayout.EAST);

        // Main Findings Table
        masterTable = new JTable(findingsModel);
        masterTable.setAutoCreateRowSorter(true);
        masterTable.setBackground(BURP_TABLE_BG);
        masterTable.setForeground(BURP_TEXT);
        masterTable.setGridColor(BURP_BORDER);
        masterTable.setSelectionBackground(BURP_SELECTION);
        masterTable.setSelectionForeground(RoleTraceTheme.SELECTION_TEXT);
        masterTable.setRowHeight(23);
        masterTable.setFont(FONT_LABEL);
        masterTable.setShowGrid(true);
        masterTable.setIntercellSpacing(new Dimension(1, 1));

        JTableHeader header = masterTable.getTableHeader();
        header.setBackground(BURP_HEADER_BG);
        header.setForeground(BURP_TEXT);
        header.setFont(FONT_HEADER);
        header.setReorderingAllowed(false);

        masterTable.setDefaultRenderer(Object.class, new SeverityRowRenderer());

        int[] masterWidths = {160, 60, 180, 55, 80, 50, 100, 260, 90, 110};
        for (int i = 0; i < masterWidths.length && i < masterTable.getColumnModel().getColumnCount(); i++) {
            masterTable.getColumnModel().getColumn(i).setPreferredWidth(masterWidths[i]);
        }

        // Initialize Inspector Code Areas
        initInspectorArea(masterRequestArea);
        initInspectorArea(masterResponseArea);
        initInspectorArea(masterPocArea);
        initInspectorArea(masterBountyArea);
        initInspectorArea(masterAdvisoryArea);

        masterTable.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting()) return;
            int r = masterTable.getSelectedRow();
            if (r >= 0) {
                Finding f = findingsModel.findingAt(masterTable.convertRowIndexToModel(r));
                currentMasterFinding = f;
                loadMasterFindingInspector(f);
            }
        });

        masterTable.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 2 && currentMasterFinding != null && burpHandler != null) {
                    if (!currentMasterFinding.evidence().isEmpty()) {
                        burpHandler.sendToRepeater(
                            currentMasterFinding.evidence().get(0).formattedRequest(),
                            "RoleTrace: " + currentMasterFinding.primaryPath()
                        );
                        statusLabel.setText("Double-click: Sent " + currentMasterFinding.primaryPath() + " to Burp Repeater");
                    }
                }
            }
        });

        addContextMenu(masterTable, () -> {
            int r = masterTable.getSelectedRow();
            return (r >= 0) ? findingsModel.findingAt(masterTable.convertRowIndexToModel(r)) : null;
        });

        JScrollPane tableScroll = darkScrollPane(masterTable);

        // Lower Inspector Tabs (Native Burp layout)
        JTabbedPane masterTabs = new JTabbedPane();
        masterTabs.setBackground(BURP_PANEL_BG);
        masterTabs.setForeground(BURP_TEXT);
        masterTabs.setFont(FONT_BOLD);

        masterTabs.addTab("Request",               darkScrollPane(masterRequestArea));
        masterTabs.addTab("Response",              darkScrollPane(masterResponseArea));
        masterTabs.addTab("Reproduction PoC",      darkScrollPane(masterPocArea));
        masterTabs.addTab("Bug Bounty Report",     darkScrollPane(masterBountyArea));
        masterTabs.addTab("Advisory & Guidance",   darkScrollPane(masterAdvisoryArea));

        // Inspector Toolbar
        JPanel detailHeader = new JPanel(new BorderLayout());
        detailHeader.setBackground(BURP_PANEL_BG);
        detailHeader.setBorder(new MatteBorder(1, 0, 1, 0, BURP_BORDER));

        JLabel detailLabel = new JLabel("  Finding Details & HTTP Evidence");
        detailLabel.setFont(FONT_HEADER);
        detailLabel.setForeground(BURP_MUTED);

        JPanel detailActions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 2));
        detailActions.setOpaque(false);

        JButton repBtn    = burpButton("Send to Repeater", BURP_INPUT_BG);
        JButton intBtn    = burpButton("Send to Intruder", BURP_INPUT_BG);
        JButton curBtn    = burpButton("Copy cURL", BURP_INPUT_BG);
        JButton bountyBtn = burpButton("Copy Bounty Report", BURP_ORANGE);

        repBtn.addActionListener(e -> dispatchFindingToRepeater(currentMasterFinding));
        intBtn.addActionListener(e -> dispatchFindingToIntruder(currentMasterFinding));
        curBtn.addActionListener(e -> copyFindingCurl(currentMasterFinding));
        bountyBtn.addActionListener(e -> copyBugBountyReport(currentMasterFinding));

        detailActions.add(repBtn);
        detailActions.add(intBtn);
        detailActions.add(curBtn);
        detailActions.add(bountyBtn);

        detailHeader.add(detailLabel,   BorderLayout.WEST);
        detailHeader.add(detailActions, BorderLayout.EAST);

        JPanel detailWrapper = new JPanel(new BorderLayout());
        detailWrapper.setBackground(BURP_PANEL_BG);
        detailWrapper.add(detailHeader, BorderLayout.NORTH);
        detailWrapper.add(masterTabs,   BorderLayout.CENTER);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tableScroll, detailWrapper);
        split.setBackground(BURP_BG);
        split.setDividerLocation(340);
        split.setDividerSize(4);
        split.setResizeWeight(0.55);
        split.setBorder(null);

        panel.add(filterBar, BorderLayout.NORTH);
        panel.add(split,     BorderLayout.CENTER);
        return panel;
    }

    private void initInspectorArea(JTextArea area) {
        area.setFont(FONT_MONO);
        area.setBackground(BURP_TABLE_BG);
        area.setForeground(BURP_TEXT);
        area.setCaretColor(BURP_ORANGE);
        area.setEditable(false);
        area.setBorder(new EmptyBorder(8, 12, 8, 12));
        addTextContextMenu(area);
    }

    private void loadMasterFindingInspector(Finding f) {
        if (f == null) return;
        masterRequestArea.setText(f.primaryRequest());
        masterRequestArea.setCaretPosition(0);
        masterResponseArea.setText(f.primaryResponse());
        masterResponseArea.setCaretPosition(0);

        // Exploit PoC Walkthrough
        StringBuilder poc = new StringBuilder();
        poc.append("Target Host:     ").append(f.targetHost()).append("\n");
        poc.append("Endpoint / Path: ").append(f.primaryPath()).append("\n");
        poc.append("Severity:        ").append(f.severity()).append(" (CVSS v3.1: ").append(String.format(Locale.US, "%.1f", f.cvssScore())).append(")\n");
        poc.append("CVSS Vector:     ").append(f.cvssVector()).append("\n");
        poc.append("Confidence:      ").append(f.confidence()).append("\n");
        poc.append("Target Actor:    ").append(f.actorId()).append("\n");
        poc.append("Affected State:  ").append(f.affectedState()).append("\n");
        poc.append("CWE Mapping:     ").append(f.cwe()).append("\n");
        poc.append("OWASP Category:  ").append(f.owasp()).append("\n");
        if (f.chainId() != null) poc.append("Attack Chain:    ").append(f.chainId()).append("\n");
        poc.append("\n--- STEP-BY-STEP REPRODUCTION (PoC) ---\n");
        poc.append(f.pocSteps()).append("\n\n");
        poc.append("--- ROOT CAUSE & TECHNICAL ANALYSIS ---\n");
        poc.append(f.description()).append("\n");

        masterPocArea.setText(poc.toString());
        masterPocArea.setCaretPosition(0);

        // Live Bug Bounty Report
        masterBountyArea.setText(generateBugBountyMarkdown(f));
        masterBountyArea.setCaretPosition(0);

        // Technical Advisory & Remediation
        StringBuilder adv = new StringBuilder();
        adv.append("VULNERABILITY: ").append(f.title()).append("\n");
        adv.append("CWE:           ").append(f.cwe()).append("\n");
        adv.append("OWASP:         ").append(f.owasp()).append("\n");
        adv.append("CVSS Score:    ").append(String.format(Locale.US, "%.1f", f.cvssScore())).append(" [").append(f.severity()).append("]\n\n");
        adv.append("REMEDIATION GUIDANCE:\n");
        adv.append(f.remediation() != null ? f.remediation() : "Enforce strict server-side authorization checks.");

        masterAdvisoryArea.setText(adv.toString());
        masterAdvisoryArea.setCaretPosition(0);
    }

    private JButton createCategoryPillButton(BugCategory cat) {
        JButton btn = new JButton(cat.label() + " (0)");
        btn.setFont(FONT_HEADER);
        btn.setFocusPainted(false);
        btn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        applyPillStyle(btn, cat == selectedPillCategory);

        btn.addActionListener(e -> {
            selectedPillCategory = cat;
            updateCategoryPillStyles();
            applyMasterFilters();
        });
        return btn;
    }

    private void applyPillStyle(JButton btn, boolean active) {
        btn.setForeground(active ? BURP_ORANGE : BURP_MUTED);
        btn.setBackground(active ? BURP_HOVER_BG : BURP_INPUT_BG);
        btn.setBorder(new CompoundBorder(
            new LineBorder(active ? BURP_ORANGE : BURP_BORDER, 1),
            new EmptyBorder(2, 8, 2, 8)
        ));
    }

    private void updateCategoryPillStyles() {
        for (var entry : pillButtons.entrySet()) {
            applyPillStyle(entry.getValue(), entry.getKey() == selectedPillCategory);
        }
    }

    private void applyMasterFilters() {
        String query = masterSearchField.getText().trim().toLowerCase();
        String sevChoice = (String) masterSevCombo.getSelectedItem();
        boolean filterSev = sevChoice != null && !sevChoice.equalsIgnoreCase("ALL SEVERITIES");

        List<Finding> filtered = allObservedFindings.stream()
            .filter(f -> {
                if (selectedPillCategory != BugCategory.ALL && !matchesCategory(f, selectedPillCategory)) {
                    return false;
                }
                if (filterSev && !f.severity().name().equalsIgnoreCase(sevChoice)) {
                    return false;
                }
                if (!query.isEmpty()) {
                    String full = (f.targetHost() + " " + f.primaryPath() + " " + f.title() + " "
                        + f.cwe() + " " + f.actorId() + " " + f.description()).toLowerCase();
                    if (!full.contains(query)) return false;
                }
                return true;
            })
            .toList();

        findingsModel.setFindings(filtered);
    }

    private static boolean matchesCategory(Finding f, BugCategory cat) {
        if (f == null) return false;
        String t = (f.title() + " " + f.cwe() + " " + f.description() + " " + f.invariantId()).toLowerCase();
        return switch (cat) {
            case ALL -> true;
            case IDOR -> t.contains("idor") || t.contains("bola") || t.contains("cwe-639") || t.contains("object level") || t.contains("tenant");
            case ACCESS -> t.contains("bfla") || t.contains("cwe-285") || t.contains("cwe-306") || t.contains("cwe-863") || t.contains("privilege") || t.contains("role") || t.contains("admin") || t.contains("unauthenticated access") || t.contains("cors") || t.contains("cwe-942") || t.contains("verb tampering") || t.contains("cwe-650") || t.contains("path normalization");
            case MASS -> t.contains("mass assignment") || t.contains("cwe-915") || t.contains("arbitrary role") || t.contains("privilege escalation");
            case GRAPHQL -> t.contains("graphql") || t.contains("introspection") || t.contains("schema");
            case OTP -> t.contains("otp") || t.contains("2fa") || t.contains("mfa") || t.contains("cwe-294") || t.contains("cwe-287") || t.contains("cwe-307");
            case SESSION -> t.contains("session") || t.contains("fixation") || t.contains("cwe-384") || t.contains("cwe-613") || t.contains("logout");
            case RESET -> t.contains("reset") || t.contains("cwe-640") || t.contains("poisoning") || t.contains("host header");
            case JWT -> t.contains("jwt") || t.contains("token") || t.contains("algorithm") || t.contains("entropy") || t.contains("cwe-345");
        };
    }

    // =========================================================================
    // Tab 1: Secrets & Client Hunter (Client-Side JS & Secrets Hunter)
    // =========================================================================

    private JPanel buildFileAnalyzerPanel() {
        JPanel panel = new JPanel(new BorderLayout());
        panel.setBackground(BURP_BG);

        // Header / Filter Bar
        JPanel topHeader = new JPanel(new BorderLayout());
        topHeader.setBackground(BURP_PANEL_BG);
        topHeader.setBorder(new CompoundBorder(
            new MatteBorder(0, 0, 1, 0, BURP_BORDER),
            new EmptyBorder(4, 10, 4, 10)
        ));

        JLabel titleLbl = new JLabel("Client-Side Secrets, Leaked Credentials & RBAC Flaws");
        titleLbl.setFont(FONT_BOLD);
        titleLbl.setForeground(BURP_TEXT);

        fileStatsBadge = new JLabel("0 Findings Observed");
        fileStatsBadge.setFont(FONT_HEADER);
        fileStatsBadge.setForeground(BURP_MUTED);

        topHeader.add(titleLbl,        BorderLayout.WEST);
        topHeader.add(fileStatsBadge,  BorderLayout.EAST);

        // File Findings Table
        fileTable = new JTable(fileFindingsModel);
        fileTable.setAutoCreateRowSorter(true);
        fileTable.setBackground(BURP_TABLE_BG);
        fileTable.setForeground(BURP_TEXT);
        fileTable.setGridColor(BURP_BORDER);
        fileTable.setSelectionBackground(BURP_SELECTION);
        fileTable.setSelectionForeground(RoleTraceTheme.SELECTION_TEXT);
        fileTable.setRowHeight(23);
        fileTable.setFont(FONT_LABEL);
        fileTable.setShowGrid(true);
        fileTable.setIntercellSpacing(new Dimension(1, 1));

        JTableHeader fth = fileTable.getTableHeader();
        fth.setBackground(BURP_HEADER_BG);
        fth.setForeground(BURP_TEXT);
        fth.setFont(FONT_HEADER);
        fth.setReorderingAllowed(false);

        fileTable.setDefaultRenderer(Object.class, new FileSeverityRenderer());

        int[] fileWidths = {160, 80, 100, 160, 180, 220, 50, 220, 280};
        for (int i = 0; i < fileWidths.length && i < fileTable.getColumnModel().getColumnCount(); i++) {
            fileTable.getColumnModel().getColumn(i).setPreferredWidth(fileWidths[i]);
        }

        fileTable.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting()) return;
            int r = fileTable.getSelectedRow();
            if (r >= 0) {
                currentFileFinding = fileFindingsModel.findingAt(fileTable.convertRowIndexToModel(r));
                loadFileFindingDetail(currentFileFinding);
            }
        });

        addFileContextMenu(fileTable);
        JScrollPane tableScroll = darkScrollPane(fileTable);

        // Lower Inspector Tabs
        JTabbedPane inspectorTabs = new JTabbedPane();
        inspectorTabs.setBackground(BURP_PANEL_BG);
        inspectorTabs.setForeground(BURP_TEXT);
        inspectorTabs.setFont(FONT_BOLD);

        fileCodeArea     = createCodeArea();
        filePocArea      = createCodeArea();
        fileBountyArea   = createCodeArea();
        fileRequestArea  = createCodeArea();
        fileResponseArea = createCodeArea();
        fileDetailArea   = createCodeArea();

        addTextContextMenu(fileCodeArea);
        addTextContextMenu(filePocArea);
        addTextContextMenu(fileBountyArea);
        addTextContextMenu(fileRequestArea);
        addTextContextMenu(fileResponseArea);
        addTextContextMenu(fileDetailArea);

        inspectorTabs.addTab("Code Snippet",           darkScrollPane(fileCodeArea));
        inspectorTabs.addTab("Exploit Script",         darkScrollPane(filePocArea));
        inspectorTabs.addTab("Bug Bounty Report",      darkScrollPane(fileBountyArea));
        inspectorTabs.addTab("Request",                darkScrollPane(fileRequestArea));
        inspectorTabs.addTab("Response",               darkScrollPane(fileResponseArea));
        inspectorTabs.addTab("Advisory & Remediation", darkScrollPane(fileDetailArea));

        // Inspector Toolbar
        JPanel inspectHeader = new JPanel(new BorderLayout());
        inspectHeader.setBackground(BURP_PANEL_BG);
        inspectHeader.setBorder(new MatteBorder(1, 0, 1, 0, BURP_BORDER));

        JLabel insLbl = new JLabel("  Client-Side Vulnerability Detail");
        insLbl.setFont(FONT_HEADER);
        insLbl.setForeground(BURP_MUTED);

        JPanel actBar = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 2));
        actBar.setOpaque(false);

        JButton repBtn    = burpButton("Send to Repeater", BURP_INPUT_BG);
        JButton intBtn    = burpButton("Send to Intruder", BURP_INPUT_BG);
        JButton snipBtn   = burpButton("Copy Snippet", BURP_INPUT_BG);
        JButton pocBtn    = burpButton("Copy Exploit Script", BURP_INPUT_BG);
        JButton bountyBtn = burpButton("Copy Bounty Report", BURP_ORANGE);

        repBtn.addActionListener(e -> {
            if (currentFileFinding != null) {
                String req = "GET " + currentFileFinding.filePath() + " HTTP/1.1\nHost: " + currentFileFinding.targetHost() + "\n\n";
                if (burpHandler != null) burpHandler.sendToRepeater(req, "RoleTrace: " + currentFileFinding.title());
                else copyToClipboard(currentFileFinding.fileUrl());
                statusLabel.setText("Sent file URL to Burp Repeater");
            }
        });

        intBtn.addActionListener(e -> {
            if (currentFileFinding != null) {
                String req = "GET " + currentFileFinding.filePath() + " HTTP/1.1\nHost: " + currentFileFinding.targetHost() + "\n\n";
                if (burpHandler != null) burpHandler.sendToIntruder(req);
                else copyToClipboard(currentFileFinding.fileUrl());
                statusLabel.setText("Sent file URL to Burp Intruder");
            }
        });

        snipBtn.addActionListener(e -> {
            if (currentFileFinding != null) {
                copyToClipboard(currentFileFinding.matchedSnippet());
                statusLabel.setText("Code snippet copied to clipboard");
            }
        });

        pocBtn.addActionListener(e -> {
            if (currentFileFinding != null) {
                copyToClipboard(currentFileFinding.exploitPoc());
                statusLabel.setText("Browser console exploit script copied");
            }
        });

        bountyBtn.addActionListener(e -> copyFileBountyReport(currentFileFinding));

        actBar.add(repBtn);
        actBar.add(intBtn);
        actBar.add(snipBtn);
        actBar.add(pocBtn);
        actBar.add(bountyBtn);

        inspectHeader.add(insLbl,  BorderLayout.WEST);
        inspectHeader.add(actBar,  BorderLayout.EAST);

        JPanel detailWrapper = new JPanel(new BorderLayout());
        detailWrapper.setBackground(BURP_PANEL_BG);
        detailWrapper.add(inspectHeader, BorderLayout.NORTH);
        detailWrapper.add(inspectorTabs, BorderLayout.CENTER);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tableScroll, detailWrapper);
        split.setBackground(BURP_BG);
        split.setDividerLocation(340);
        split.setDividerSize(4);
        split.setResizeWeight(0.55);
        split.setBorder(null);

        panel.add(topHeader, BorderLayout.NORTH);
        panel.add(split,     BorderLayout.CENTER);

        return panel;
    }

    private void onNewFileFinding(FileFinding ff) {
        fileFindingsModel.addFinding(ff);
        updateFileTabCount();

        if (ff.isCritical100Percent()) {
            statusLabel.setForeground(SEV_CRITICAL);
            statusLabel.setText("100% Confirmed Exploit: [" + ff.bugClass() + "] in " + ff.filePath() + ":" + ff.lineNumber());
        }
    }

    private void updateFileTabCount() {
        int count = fileFindingsModel.getCount();
        if (mainTabs != null && mainTabs.getTabCount() >= 2) {
            mainTabs.setTitleAt(1, "Secrets & Client Hunter (" + count + ")");
        }
        if (fileStatsBadge != null) {
            long crit = engine.fileAnalyzer().allFindings().stream()
                .filter(FileFinding::isCritical100Percent).count();
            fileStatsBadge.setText(count + " Findings [" + crit + " Confirmed Exploits]");
            fileStatsBadge.setForeground(crit > 0 ? SEV_CRITICAL : BURP_MUTED);
        }
        updateDashboardMetrics();
    }

    private void loadFileFindingDetail(FileFinding ff) {
        if (ff == null) return;

        if (fileCodeArea != null) {
            StringBuilder code = new StringBuilder();
            code.append("// File: ").append(ff.filePath()).append(" (Line ").append(ff.lineNumber()).append(")\n");
            code.append("// Matched snippet:\n\n");
            code.append("    ").append(ff.matchedSnippet()).append("\n\n");
            code.append("// Context preview:\n");
            code.append(ff.rawSnippetContext());
            fileCodeArea.setText(code.toString());
            fileCodeArea.setCaretPosition(0);
        }

        if (filePocArea != null) {
            filePocArea.setText(ff.exploitPoc());
            filePocArea.setCaretPosition(0);
        }

        if (fileBountyArea != null) {
            fileBountyArea.setText(generateFileBountyMarkdown(ff));
            fileBountyArea.setCaretPosition(0);
        }

        if (fileRequestArea != null) {
            fileRequestArea.setText(ff.rawRequest() != null && !ff.rawRequest().isBlank()
                ? ff.rawRequest()
                : "GET " + ff.filePath() + " HTTP/1.1\nHost: " + ff.targetHost() + "\nAccept: */*\n\n");
            fileRequestArea.setCaretPosition(0);
        }

        if (fileResponseArea != null) {
            fileResponseArea.setText(ff.rawResponse() != null && !ff.rawResponse().isBlank()
                ? ff.rawResponse()
                : "HTTP/1.1 200 OK\nContent-Type: application/javascript\n\n" + (ff.rawSnippetContext().isBlank() ? ff.matchedSnippet() : ff.rawSnippetContext()));
            fileResponseArea.setCaretPosition(0);
        }

        if (fileDetailArea != null) {
            StringBuilder adv = new StringBuilder();
            adv.append("TITLE:       ").append(ff.title()).append("\n");
            adv.append("FILE:        ").append(ff.filePath()).append(":").append(ff.lineNumber()).append("\n");
            adv.append("SEVERITY:    ").append(ff.severity()).append("\n");
            adv.append("CONFIDENCE:  ").append(ff.confidence()).append("\n");
            adv.append("CWE:         ").append(ff.cwe()).append("\n");
            adv.append("OWASP:       ").append(ff.owasp()).append("\n\n");
            adv.append("DESCRIPTION:\n").append(ff.description()).append("\n\n");
            adv.append("REMEDIATION:\n");
            adv.append("1. Never enforce authentication, 2FA, or role-based access control exclusively on the client.\n");
            adv.append("2. Rotate and revoke any hardcoded API keys or service credentials immediately.\n");
            adv.append("3. Enforce strict server-side session checks on every API endpoint.\n");
            fileDetailArea.setText(adv.toString());
            fileDetailArea.setCaretPosition(0);
        }
    }

    private void addFileContextMenu(JTable table) {
        JPopupMenu menu = new JPopupMenu();
        menu.setBackground(BURP_PANEL_BG);
        menu.setBorder(new LineBorder(BURP_BORDER, 1));

        JMenuItem repItem    = styledMenuItem("Send File URL to Burp Repeater");
        JMenuItem intItem    = styledMenuItem("Send File URL to Burp Intruder");
        JMenuItem copySnip   = styledMenuItem("Copy Code Snippet");
        JMenuItem copySecret = styledMenuItem("Copy Leaked Secret / Credential");
        JMenuItem copyPoc    = styledMenuItem("Copy Browser Exploit Script");
        JMenuItem copyCurl   = styledMenuItem("Copy as Kali Terminal cURL");
        JMenuItem copyBounty = styledMenuItem("Copy Bug Bounty Report (Markdown)");

        repItem.addActionListener(e -> {
            if (currentFileFinding != null) {
                String req = "GET " + currentFileFinding.filePath() + " HTTP/1.1\nHost: " + currentFileFinding.targetHost() + "\n\n";
                if (burpHandler != null) burpHandler.sendToRepeater(req, "RoleTrace: " + currentFileFinding.title());
                else copyToClipboard(currentFileFinding.fileUrl());
                statusLabel.setText("Sent file URL to Burp Repeater");
            }
        });

        intItem.addActionListener(e -> {
            if (currentFileFinding != null) {
                String req = "GET " + currentFileFinding.filePath() + " HTTP/1.1\nHost: " + currentFileFinding.targetHost() + "\n\n";
                if (burpHandler != null) burpHandler.sendToIntruder(req);
                else copyToClipboard(currentFileFinding.fileUrl());
                statusLabel.setText("Sent file URL to Burp Intruder");
            }
        });

        copySnip.addActionListener(e -> {
            if (currentFileFinding != null) copyToClipboard(currentFileFinding.matchedSnippet());
        });

        copySecret.addActionListener(e -> {
            if (currentFileFinding != null && currentFileFinding.extractedSecret() != null) {
                copyToClipboard(currentFileFinding.extractedSecret());
            }
        });

        copyPoc.addActionListener(e -> {
            if (currentFileFinding != null) copyToClipboard(currentFileFinding.exploitPoc());
        });

        copyCurl.addActionListener(e -> {
            if (currentFileFinding != null) {
                copyToClipboard(TelegramAlertService.buildFileCurl(currentFileFinding, currentFileFinding.targetHost()));
            }
        });

        copyBounty.addActionListener(e -> {
            if (currentFileFinding != null) copyFileBountyReport(currentFileFinding);
        });

        menu.add(repItem);
        menu.add(intItem);
        menu.addSeparator();
        menu.add(copySnip);
        menu.add(copySecret);
        menu.add(copyPoc);
        menu.add(copyCurl);
        menu.addSeparator();
        menu.add(copyBounty);

        table.setComponentPopupMenu(menu);

        table.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 2 && currentFileFinding != null && burpHandler != null) {
                    String req = "GET " + currentFileFinding.filePath() + " HTTP/1.1\nHost: " + currentFileFinding.targetHost() + "\n\n";
                    burpHandler.sendToRepeater(req, "RoleTrace: " + currentFileFinding.title());
                    statusLabel.setText("Double-click: Sent " + currentFileFinding.title() + " to Burp Repeater");
                }
            }

            @Override
            public void mousePressed(MouseEvent e) {
                if (SwingUtilities.isRightMouseButton(e)) {
                    int r = table.rowAtPoint(e.getPoint());
                    if (r >= 0 && r < table.getRowCount()) {
                        table.setRowSelectionInterval(r, r);
                    }
                }
            }
        });
    }

    // =========================================================================
    // Tab 2: Active Verification Engine (Live Non-Destructive Replay Prober)
    // =========================================================================

    private JPanel buildActiveVerifierPanel() {
        JPanel panel = new JPanel(new BorderLayout());
        panel.setBackground(BURP_BG);

        // Header / Control bar
        JPanel controlBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 12, 4));
        controlBar.setBackground(BURP_PANEL_BG);
        controlBar.setBorder(new CompoundBorder(
            new MatteBorder(0, 0, 1, 0, BURP_BORDER),
            new EmptyBorder(4, 10, 4, 10)
        ));

        JLabel titleLbl = new JLabel("Active Probes:");
        titleLbl.setFont(FONT_HEADER);
        titleLbl.setForeground(BURP_MUTED);
        controlBar.add(titleLbl);

        JCheckBox masterCheck = burpCheckBox("Master Prober", EngineConfig.isActiveProbingEnabled());
        masterCheck.addActionListener(e -> EngineConfig.setActiveProbingEnabled(masterCheck.isSelected()));

        JCheckBox otpCheck = burpCheckBox("OTP Replay", EngineConfig.isActiveOtpReplayProbing());
        otpCheck.addActionListener(e -> EngineConfig.setActiveOtpReplayProbing(otpCheck.isSelected()));

        JCheckBox logoutCheck = burpCheckBox("Logout Invalidation", EngineConfig.isActiveLogoutProbing());
        logoutCheck.addActionListener(e -> EngineConfig.setActiveLogoutProbing(logoutCheck.isSelected()));

        JCheckBox corsCheck = burpCheckBox("CORS Reflection", EngineConfig.isActiveCorsProbing());
        corsCheck.addActionListener(e -> EngineConfig.setActiveCorsProbing(corsCheck.isSelected()));

        JCheckBox idorCheck = burpCheckBox("BOLA / IDOR Differential", EngineConfig.isActiveIdorProbing());
        idorCheck.addActionListener(e -> EngineConfig.setActiveIdorProbing(idorCheck.isSelected()));

        JCheckBox canaryCheck = burpCheckBox("Secret Canary Validator", EngineConfig.isSecretCanaryValidationEnabled());
        canaryCheck.addActionListener(e -> EngineConfig.setSecretCanaryValidationEnabled(canaryCheck.isSelected()));

        controlBar.add(masterCheck);
        controlBar.add(otpCheck);
        controlBar.add(logoutCheck);
        controlBar.add(corsCheck);
        controlBar.add(idorCheck);
        controlBar.add(canaryCheck);

        // Telemetry Table
        activeProbeTable = new JTable(activeProbeModel);
        activeProbeTable.setAutoCreateRowSorter(true);
        activeProbeTable.setBackground(BURP_TABLE_BG);
        activeProbeTable.setForeground(BURP_TEXT);
        activeProbeTable.setGridColor(BURP_BORDER);
        activeProbeTable.setSelectionBackground(BURP_SELECTION);
        activeProbeTable.setSelectionForeground(RoleTraceTheme.SELECTION_TEXT);
        activeProbeTable.setRowHeight(23);
        activeProbeTable.setFont(FONT_LABEL);
        activeProbeTable.setShowGrid(true);
        activeProbeTable.setIntercellSpacing(new Dimension(1, 1));

        JTableHeader pth = activeProbeTable.getTableHeader();
        pth.setBackground(BURP_HEADER_BG);
        pth.setForeground(BURP_TEXT);
        pth.setFont(FONT_HEADER);
        pth.setReorderingAllowed(false);

        activeProbeTable.setDefaultRenderer(Object.class, new ActiveProbeRenderer());

        int[] probeWidths = {90, 160, 240, 160, 380};
        for (int i = 0; i < probeWidths.length && i < activeProbeTable.getColumnModel().getColumnCount(); i++) {
            activeProbeTable.getColumnModel().getColumn(i).setPreferredWidth(probeWidths[i]);
        }

        initInspectorArea(probeRequestArea);
        initInspectorArea(probeResponseArea);

        activeProbeTable.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting()) return;
            int r = activeProbeTable.getSelectedRow();
            if (r >= 0 && r < activeProbeResults.size()) {
                currentProbeResult = activeProbeResults.get(activeProbeTable.convertRowIndexToModel(r));
                loadProbeDetail(currentProbeResult);
            }
        });

        JScrollPane tableScroll = darkScrollPane(activeProbeTable);

        // Lower Probe Inspector
        JTabbedPane probeTabs = new JTabbedPane();
        probeTabs.setBackground(BURP_PANEL_BG);
        probeTabs.setForeground(BURP_TEXT);
        probeTabs.setFont(FONT_BOLD);
        probeTabs.addTab("Raw Probe Request",  darkScrollPane(probeRequestArea));
        probeTabs.addTab("Raw Probe Response", darkScrollPane(probeResponseArea));

        JPanel probeInspectHeader = new JPanel(new BorderLayout());
        probeInspectHeader.setBackground(BURP_PANEL_BG);
        probeInspectHeader.setBorder(new MatteBorder(1, 0, 1, 0, BURP_BORDER));

        JLabel pLbl = new JLabel("  Active Probe Verification Telemetry");
        pLbl.setFont(FONT_HEADER);
        pLbl.setForeground(BURP_MUTED);

        JPanel pActions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 2));
        pActions.setOpaque(false);
        JButton pRepBtn = burpButton("Send to Repeater", BURP_INPUT_BG);
        JButton pCurBtn = burpButton("Copy cURL", BURP_INPUT_BG);

        pRepBtn.addActionListener(e -> {
            if (currentProbeResult != null && currentProbeResult.probeExchange() != null) {
                String req = formatExchangeRequest(currentProbeResult.probeExchange());
                if (burpHandler != null) burpHandler.sendToRepeater(req, "RoleTrace Probe: " + currentProbeResult.probeType());
                else copyToClipboard(req);
                statusLabel.setText("Sent active probe request to Burp Repeater");
            }
        });

        pCurBtn.addActionListener(e -> {
            if (currentProbeResult != null && currentProbeResult.probeExchange() != null) {
                copyToClipboard(rawRequestToCurl(formatExchangeRequest(currentProbeResult.probeExchange())));
                statusLabel.setText("Probe cURL copied to clipboard");
            }
        });

        pActions.add(pRepBtn);
        pActions.add(pCurBtn);
        probeInspectHeader.add(pLbl,     BorderLayout.WEST);
        probeInspectHeader.add(pActions, BorderLayout.EAST);

        JPanel detailWrapper = new JPanel(new BorderLayout());
        detailWrapper.setBackground(BURP_PANEL_BG);
        detailWrapper.add(probeInspectHeader, BorderLayout.NORTH);
        detailWrapper.add(probeTabs,          BorderLayout.CENTER);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tableScroll, detailWrapper);
        split.setBackground(BURP_BG);
        split.setDividerLocation(340);
        split.setDividerSize(4);
        split.setResizeWeight(0.55);
        split.setBorder(null);

        panel.add(controlBar, BorderLayout.NORTH);
        panel.add(split,      BorderLayout.CENTER);

        return panel;
    }

    private static JCheckBox burpCheckBox(String text, boolean initial) {
        JCheckBox cb = new JCheckBox(text, initial);
        cb.setFont(FONT_LABEL);
        cb.setForeground(BURP_TEXT);
        cb.setOpaque(false);
        cb.setFocusPainted(false);
        return cb;
    }

    private static DefaultTableModel createActiveProbeTableModel() {
        String[] cols = {"Timestamp", "Probe Type", "Target Endpoint", "Verdict", "Verification Details"};
        return new DefaultTableModel(cols, 0) {
            @Override
            public boolean isCellEditable(int r, int c) { return false; }
        };
    }

    private void onNewProbeResult(ActiveProbeResult res) {
        if (res == null) return;
        activeProbeResults.add(0, res);
        String ts = TS_FMT.format(Instant.now());
        String target = (res.originalExchange() != null) ? res.originalExchange().host() + res.originalExchange().path() : "Target";
        String verdict = res.exploitConfirmed() ? "CONFIRMED EXPLOIT" : "VERIFIED SAFE";

        activeProbeModel.insertRow(0, new Object[]{
            ts, res.probeType(), target, verdict, res.description()
        });

        if (res.exploitConfirmed()) {
            statusLabel.setForeground(SEV_CRITICAL);
            statusLabel.setText("Confirmed Exploit Proven: " + res.probeType() + " against " + target);
        }

        updateDashboardMetrics();
    }

    private void loadProbeDetail(ActiveProbeResult res) {
        if (res == null) return;
        if (res.probeExchange() != null) {
            probeRequestArea.setText(formatExchangeRequest(res.probeExchange()));
            probeResponseArea.setText(formatExchangeResponse(res.probeExchange()));
        } else if (res.originalExchange() != null) {
            probeRequestArea.setText(formatExchangeRequest(res.originalExchange()));
            probeResponseArea.setText(formatExchangeResponse(res.originalExchange()));
        } else {
            probeRequestArea.setText("# No probe request captured.");
            probeResponseArea.setText("# No probe response captured.");
        }
        probeRequestArea.setCaretPosition(0);
        probeResponseArea.setCaretPosition(0);
    }

    private static String formatExchangeRequest(HttpExchange ex) {
        if (ex == null) return "";
        StringBuilder sb = new StringBuilder();
        sb.append(ex.method()).append(" ").append(ex.path()).append(" HTTP/1.1\n");
        sb.append("Host: ").append(ex.host()).append("\n");
        for (var e : ex.requestHeaders().entrySet()) {
            if (!e.getKey().equalsIgnoreCase("Host")) {
                sb.append(e.getKey()).append(": ").append(e.getValue()).append("\n");
            }
        }
        sb.append("\n");
        if (ex.requestBody() != null && !ex.requestBody().isBlank()) {
            sb.append(ex.requestBody());
        }
        return sb.toString();
    }

    private static String formatExchangeResponse(HttpExchange ex) {
        if (ex == null) return "";
        StringBuilder sb = new StringBuilder();
        sb.append("HTTP/1.1 ").append(ex.statusCode()).append("\n");
        for (var e : ex.responseHeaders().entrySet()) {
            sb.append(e.getKey()).append(": ").append(e.getValue()).append("\n");
        }
        sb.append("\n");
        if (ex.responseBody() != null && !ex.responseBody().isBlank()) {
            sb.append(ex.responseBody());
        }
        return sb.toString();
    }

    // =========================================================================
    // Tab 3: Correlated Attack Chains
    // =========================================================================

    private JPanel buildChainsPanel() {
        JPanel panel = new JPanel(new BorderLayout());
        panel.setBackground(BURP_BG);

        chainsArea.setEditable(false);
        chainsArea.setBackground(BURP_TABLE_BG);
        chainsArea.setForeground(BURP_TEXT);
        chainsArea.setFont(FONT_MONO);
        chainsArea.setBorder(new EmptyBorder(12, 12, 12, 12));
        chainsArea.setText("No attack chains detected yet.\nRun 'Scan Now' after observing multi-step authentication traffic.");
        addTextContextMenu(chainsArea);

        JButton copyChainsBtn = burpButton("Copy Attack Chains", BURP_INPUT_BG);
        copyChainsBtn.addActionListener(e -> {
            copyToClipboard(chainsArea.getText());
            statusLabel.setText("Correlated attack chains copied to clipboard");
        });

        JButton correlateBtn = burpButton("Correlate Now", BURP_ORANGE);
        correlateBtn.addActionListener(e -> rescan());

        JPanel header = sectionHeader("Correlated Multi-Step Account Takeover Attack Chains", copyChainsBtn, correlateBtn);
        panel.add(header, BorderLayout.NORTH);
        panel.add(darkScrollPane(chainsArea), BorderLayout.CENTER);
        return panel;
    }

    // =========================================================================
    // Tab 4: Executive Dashboard & Settings
    // =========================================================================

    private JPanel buildExecutiveDashboardPanel() {
        JPanel container = new JPanel();
        container.setLayout(new BoxLayout(container, BoxLayout.Y_AXIS));
        container.setBackground(BURP_BG);
        container.setBorder(new EmptyBorder(16, 20, 16, 20));

        // 1. Dashboard Header
        JPanel titleBox = new JPanel(new BorderLayout());
        titleBox.setOpaque(false);
        titleBox.setMaximumSize(new Dimension(1400, 40));

        JLabel title = new JLabel("RoleTrace Executive Threat Intelligence & Settings");
        title.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 15));
        title.setForeground(BURP_ORANGE);

        JLabel subtitle = new JLabel("Aggregated metrics across deterministic invariant state machines, active verifications, and Telegram alerts.");
        subtitle.setFont(FONT_LABEL);
        subtitle.setForeground(BURP_MUTED);

        titleBox.add(title, BorderLayout.NORTH);
        titleBox.add(subtitle, BorderLayout.SOUTH);
        container.add(titleBox);
        container.add(Box.createVerticalStrut(14));

        // 2. Metrics Grid (2x4 native cards)
        JPanel grid = new JPanel(new GridLayout(2, 4, 12, 12));
        grid.setBackground(BURP_BG);
        grid.setMaximumSize(new Dimension(1400, 180));

        grid.add(statCard("TOTAL VULNERABILITIES", statTotalVal, BURP_TEXT, "All Invariant & Script Findings"));
        grid.add(statCard("CRITICAL SEVERITY FLAWS", statCritVal, SEV_CRITICAL, "CVSS 9.0+ Confirmed Exploits"));
        grid.add(statCard("HIGH-RISK EXPLOIT VECTORS", statHighVal, SEV_HIGH, "BOLA/IDOR, BFLA & Sensitive Leaks"));
        grid.add(statCard("CORRELATED ATTACK CHAINS", statChainsVal, BURP_ORANGE, "Multi-Step Account Takeover Paths"));
        grid.add(statCard("ACTIVE PROBES SENT", statProbesVal, BURP_TEXT, "Non-Destructive Replay Verifications"));
        grid.add(statCard("EMPIRICALLY PROVEN EXPLOITS", statExploitsVal, SEV_CRITICAL, "100% Confirmed Exploit Responses"));
        grid.add(statCard("AUTH ACTORS TRACKED", statActorsVal, BURP_TEXT, "Distinct User Session FSMs"));
        grid.add(statCard("SECURITY TOKENS REGISTRY", statTokensVal, BURP_TEXT, "SHA-256 Fingerprinted Credentials"));

        container.add(grid);
        container.add(Box.createVerticalStrut(16));

        // 3. Zero False Positive Policy Card
        JPanel policyCard = new JPanel();
        policyCard.setLayout(new BoxLayout(policyCard, BoxLayout.Y_AXIS));
        policyCard.setBackground(BURP_PANEL_BG);
        policyCard.setBorder(new CompoundBorder(
            new LineBorder(BURP_BORDER, 1),
            new EmptyBorder(12, 16, 12, 16)
        ));
        policyCard.setMaximumSize(new Dimension(1400, 130));

        JLabel policyTitle = new JLabel("Zero False Positive & Canary Verification Controls");
        policyTitle.setFont(FONT_TITLE);
        policyTitle.setForeground(BURP_TEXT);
        policyCard.add(policyTitle);
        policyCard.add(Box.createVerticalStrut(8));

        JCheckBox strictPolicyCheck = new JCheckBox(
            "Strict Zero False Positive Mode (Suppresses speculative heuristics, cookie flag noise & unverified guessing)",
            EngineConfig.isStrictZeroFalsePositiveMode()
        );
        strictPolicyCheck.setFont(FONT_BOLD);
        strictPolicyCheck.setForeground(BURP_TEXT);
        strictPolicyCheck.setOpaque(false);
        strictPolicyCheck.setFocusPainted(false);
        strictPolicyCheck.addActionListener(e -> {
            EngineConfig.setStrictZeroFalsePositiveMode(strictPolicyCheck.isSelected());
            fpStatus.setText(strictPolicyCheck.isSelected() ? "Strict 0% FP: Active" : "FP Mode: Permissive");
            fpStatus.setForeground(strictPolicyCheck.isSelected() ? RoleTraceTheme.OK_GREEN : BURP_ORANGE);
            statusLabel.setText(strictPolicyCheck.isSelected() ? "Strict Zero False Positive Engine active" : "Permissive mode active");
            rescan();
        });
        policyCard.add(strictPolicyCheck);
        policyCard.add(Box.createVerticalStrut(6));

        JCheckBox canaryPolicyCheck = new JCheckBox(
            "Live Read-Only Secret Canary Verification (Authenticates extracted keys against AWS STS, OpenAI, GitHub, Stripe APIs)",
            EngineConfig.isSecretCanaryValidationEnabled()
        );
        canaryPolicyCheck.setFont(FONT_LABEL);
        canaryPolicyCheck.setForeground(BURP_TEXT);
        canaryPolicyCheck.setOpaque(false);
        canaryPolicyCheck.setFocusPainted(false);
        canaryPolicyCheck.addActionListener(e -> {
            EngineConfig.setSecretCanaryValidationEnabled(canaryPolicyCheck.isSelected());
            statusLabel.setText(canaryPolicyCheck.isSelected() ? "Secret canary verification enabled" : "Secret canary verification disabled");
        });
        policyCard.add(canaryPolicyCheck);

        container.add(policyCard);
        container.add(Box.createVerticalStrut(16));

        // 4. Telegram Bot Configuration Card
        JPanel card = new JPanel();
        card.setLayout(new BoxLayout(card, BoxLayout.Y_AXIS));
        card.setBackground(BURP_PANEL_BG);
        card.setBorder(new CompoundBorder(
            new LineBorder(BURP_BORDER, 1),
            new EmptyBorder(14, 16, 14, 16)
        ));
        card.setMaximumSize(new Dimension(1400, 360));

        JLabel cardHeader = new JLabel("Telegram Bot Real-Time Alerts & Mobile Audit Dispatch");
        cardHeader.setFont(FONT_TITLE);
        cardHeader.setForeground(BURP_TEXT);
        card.add(cardHeader);
        card.add(Box.createVerticalStrut(10));

        JLabel tokenLbl = new JLabel("Telegram Bot API Token (from @BotFather):");
        tokenLbl.setFont(FONT_BOLD);
        tokenLbl.setForeground(BURP_TEXT);
        card.add(tokenLbl);
        card.add(Box.createVerticalStrut(4));

        tokenField = styledTextField(AlertConfig.BOT_TOKEN);
        card.add(tokenField);
        card.add(Box.createVerticalStrut(10));

        JLabel chatLbl = new JLabel("Target Chat ID / Group ID (Personal or Channel):");
        chatLbl.setFont(FONT_BOLD);
        chatLbl.setForeground(BURP_TEXT);
        card.add(chatLbl);
        card.add(Box.createVerticalStrut(4));

        chatField = styledTextField(AlertConfig.CHAT_ID);
        card.add(chatField);
        card.add(Box.createVerticalStrut(12));

        JPanel optionsRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 14, 0));
        optionsRow.setOpaque(false);
        optionsRow.setMaximumSize(new Dimension(1400, 32));

        enableCheck = new JCheckBox("Enable Real-Time Alerts", AlertConfig.ALERTS_ENABLED);
        enableCheck.setFont(FONT_BOLD);
        enableCheck.setForeground(BURP_TEXT);
        enableCheck.setOpaque(false);
        enableCheck.setFocusPainted(false);

        JLabel sevLbl = new JLabel("Min Severity:");
        sevLbl.setFont(FONT_BOLD);
        sevLbl.setForeground(BURP_TEXT);

        minSevCombo = new JComboBox<>(new String[]{"LOW", "MEDIUM", "HIGH", "CRITICAL"});
        minSevCombo.setSelectedItem(AlertConfig.MIN_SEVERITY_TO_ALERT);
        minSevCombo.setBackground(BURP_INPUT_BG);
        minSevCombo.setForeground(BURP_TEXT);
        minSevCombo.setFont(FONT_BOLD);

        evidenceCheck = new JCheckBox("Include HTTP Request/Response Evidence", AlertConfig.INCLUDE_EVIDENCE_IN_ALERT);
        evidenceCheck.setFont(FONT_LABEL);
        evidenceCheck.setForeground(BURP_TEXT);
        evidenceCheck.setOpaque(false);
        evidenceCheck.setFocusPainted(false);

        optionsRow.add(enableCheck);
        optionsRow.add(sevLbl);
        optionsRow.add(minSevCombo);
        optionsRow.add(evidenceCheck);

        card.add(optionsRow);
        card.add(Box.createVerticalStrut(14));

        JPanel btnRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        btnRow.setOpaque(false);
        btnRow.setMaximumSize(new Dimension(1400, 36));

        JButton saveBtn    = burpButton("Save Settings", BURP_ORANGE);
        JButton testBtn    = burpButton("Test Connection", BURP_INPUT_BG);
        JButton sendDocBtn = burpButton("Send Full Report to Telegram", BURP_INPUT_BG);
        JButton resetBtn   = burpButton("Reset Defaults", BURP_INPUT_BG);

        saveBtn.addActionListener(e -> saveSettings());
        testBtn.addActionListener(e -> runTestConnection(testBtn));
        sendDocBtn.addActionListener(e -> dispatchFullTelegramReport());
        resetBtn.addActionListener(e -> resetSettings());

        btnRow.add(saveBtn);
        btnRow.add(testBtn);
        btnRow.add(sendDocBtn);
        btnRow.add(resetBtn);

        card.add(btnRow);
        card.add(Box.createVerticalStrut(10));

        testResultLabel = new JLabel("Ready. Click 'Test Connection' or 'Send Full Report' to verify.");
        testResultLabel.setFont(FONT_MONO);
        testResultLabel.setForeground(BURP_MUTED);
        testResultLabel.setBorder(new CompoundBorder(
            new LineBorder(BURP_BORDER, 1),
            new EmptyBorder(6, 10, 6, 10)
        ));
        testResultLabel.setOpaque(true);
        testResultLabel.setBackground(BURP_TABLE_BG);
        testResultLabel.setMaximumSize(new Dimension(1400, 30));

        card.add(testResultLabel);
        container.add(card);

        JPanel outer = new JPanel(new BorderLayout());
        outer.setBackground(BURP_BG);
        outer.add(darkScrollPane(container), BorderLayout.CENTER);
        return outer;
    }

    private JPanel buildStatusBar() {
        JPanel bar = new JPanel(new BorderLayout());
        bar.setBackground(BURP_PANEL_BG);
        bar.setBorder(new CompoundBorder(
            new MatteBorder(1, 0, 0, 0, BURP_BORDER),
            new EmptyBorder(4, 12, 4, 12)
        ));

        statusLabel.setFont(FONT_LABEL);
        statusLabel.setForeground(BURP_MUTED);

        JPanel rightStatus = new JPanel(new FlowLayout(FlowLayout.RIGHT, 14, 0));
        rightStatus.setOpaque(false);

        fpStatus.setFont(FONT_HEADER);
        fpStatus.setForeground(EngineConfig.isStrictZeroFalsePositiveMode() ? RoleTraceTheme.OK_GREEN : BURP_ORANGE);
        fpStatus.setText(EngineConfig.isStrictZeroFalsePositiveMode() ? "Strict 0% FP: Active" : "FP Mode: Permissive");

        telegramStatus.setFont(FONT_LABEL);
        telegramStatus.setForeground(BURP_MUTED);

        rightStatus.add(fpStatus);
        rightStatus.add(telegramStatus);

        bar.add(statusLabel,  BorderLayout.WEST);
        bar.add(rightStatus,  BorderLayout.EAST);
        return bar;
    }

    // =========================================================================
    // Core Actions & Dynamic Refresh
    // =========================================================================

    private void saveSettings() {
        String token = tokenField.getText().trim();
        String chat = chatField.getText().trim();
        String sev = (String) minSevCombo.getSelectedItem();
        boolean ev = evidenceCheck.isSelected();
        boolean enabled = enableCheck.isSelected();

        AlertConfig.save(token, chat, sev, ev, enabled);
        engine.telegram().updateConfig(token, chat, sev, ev, enabled);
        updateTelegramStatus();

        testResultLabel.setForeground(SEV_LOW);
        testResultLabel.setText("Settings saved successfully and persisted across Burp restarts.");
    }

    private void resetSettings() {
        tokenField.setText(AlertConfig.DEFAULT_BOT_TOKEN);
        chatField.setText(AlertConfig.DEFAULT_CHAT_ID);
        minSevCombo.setSelectedItem(AlertConfig.DEFAULT_MIN_SEV);
        evidenceCheck.setSelected(AlertConfig.DEFAULT_EVIDENCE);
        enableCheck.setSelected(AlertConfig.DEFAULT_ENABLED);

        saveSettings();
        testResultLabel.setForeground(BURP_TEXT);
        testResultLabel.setText("Reset to default Telegram bot configuration.");
    }

    private void runTestConnection(JButton sourceBtn) {
        String token = tokenField.getText().trim();
        String chat = chatField.getText().trim();

        if (token.isEmpty() || chat.isEmpty()) {
            testResultLabel.setForeground(SEV_CRITICAL);
            testResultLabel.setText("Error: Both Bot Token and Chat ID are required.");
            return;
        }

        testResultLabel.setForeground(BURP_TEXT);
        testResultLabel.setText("Connecting to Telegram API & dispatching test notification...");
        if (sourceBtn != null) sourceBtn.setEnabled(false);

        SwingWorker<TelegramAlertService.TestResult, Void> worker = new SwingWorker<>() {
            @Override
            protected TelegramAlertService.TestResult doInBackground() {
                return engine.telegram().testConnection(token, chat);
            }

            @Override
            protected void done() {
                if (sourceBtn != null) sourceBtn.setEnabled(true);
                try {
                    TelegramAlertService.TestResult res = get();
                    if (res.success()) {
                        testResultLabel.setForeground(SEV_LOW);
                        testResultLabel.setText("Connection Successful: " + res.message());
                        telegramStatus.setText("Telegram: Online (@" + res.botUsername() + ")");
                        telegramStatus.setForeground(SEV_LOW);
                    } else {
                        testResultLabel.setForeground(SEV_CRITICAL);
                        testResultLabel.setText("Connection Failed: " + res.message());
                        telegramStatus.setText("Telegram: Failed");
                        telegramStatus.setForeground(SEV_CRITICAL);
                    }
                } catch (Exception ex) {
                    testResultLabel.setForeground(SEV_CRITICAL);
                    testResultLabel.setText("Execution error: " + ex.getMessage());
                }
            }
        };
        worker.execute();
    }

    private void dispatchFullTelegramReport() {
        statusLabel.setText("Compiling and sending full HTML audit report to Telegram...");

        List<Finding> rawFindings = currentFindings();
        final List<Finding> findings = rawFindings.isEmpty() ? engine.reevaluate() : rawFindings;
        final List<AttackChain> chains = engine.correlateChains(findings);

        String htmlReport = new ReportGenerator().renderHtmlReport(findings, chains);
        final byte[] bytes = htmlReport.getBytes(StandardCharsets.UTF_8);

        SwingWorker<Boolean, Void> worker = new SwingWorker<>() {
            @Override
            protected Boolean doInBackground() {
                String caption = "RoleTrace v3.0 — Executive Security Audit Report\n"
                    + "Findings: " + findings.size() + " | Attack Chains: " + chains.size();
                return engine.telegram().sendDocumentReport("RoleTrace_v3_Audit_Report.html", bytes, caption);
            }

            @Override
            protected void done() {
                try {
                    boolean ok = get();
                    if (ok) {
                        statusLabel.setForeground(SEV_LOW);
                        statusLabel.setText("Full HTML Audit Report dispatched to Telegram successfully.");
                        JOptionPane.showMessageDialog(root,
                            "Full HTML Audit Report sent to Telegram!\nFile: RoleTrace_v3_Audit_Report.html",
                            "Telegram Dispatch", JOptionPane.INFORMATION_MESSAGE);
                    } else {
                        statusLabel.setForeground(SEV_CRITICAL);
                        statusLabel.setText("Failed to dispatch report to Telegram. Verify bot token and chat ID.");
                    }
                } catch (Exception ex) {
                    statusLabel.setForeground(SEV_CRITICAL);
                    statusLabel.setText("Telegram report error: " + ex.getMessage());
                }
            }
        };
        worker.execute();
    }

    private void rescan() {
        statusLabel.setText("Evaluating invariant state machines across all tracked traffic...");
        SwingWorker<List<Finding>, Void> worker = new SwingWorker<>() {
            @Override
            protected List<Finding> doInBackground() {
                return engine.reevaluate();
            }
            @Override
            protected void done() {
                try { refreshFromFindings(get()); }
                catch (Exception ex) {
                    statusLabel.setForeground(SEV_CRITICAL);
                    statusLabel.setText("Error during scan: " + ex.getMessage());
                }
            }
        };
        worker.execute();
    }

    private void refreshFromFindings(List<Finding> findings) {
        scheduleCoalescedUiRefresh(findings);
    }

    private void scheduleCoalescedUiRefresh(List<Finding> findings) {
        if (findings == null) return;
        latestFindingsBuffer = findings;
        if (isUiUpdatePending.compareAndSet(false, true)) {
            uiWorkerPool.schedule(() -> {
                try {
                    final List<Finding> snapshot = latestFindingsBuffer;
                    if (snapshot == null) return;

                    // 1. Attack path correlation off-EDT
                    final List<AttackChain> chains = engine.correlateChains(snapshot);

                    // 2. Attack chains narrative off-EDT
                    final StringBuilder chainText = new StringBuilder();
                    if (chains.isEmpty()) {
                        chainText.append("No attack chains detected yet.\n\n")
                                 .append("Attack chains appear when two or more individual findings for\n")
                                 .append("the same actor combine into a realistic multi-step ATO path.\n")
                                 .append("Run 'Scan Now' after observing more authentication traffic.");
                    } else {
                        int i = 1;
                        for (AttackChain c : chains) {
                            chainText.append("============================================================\n");
                            chainText.append("CHAIN #").append(i++).append("  Actor: ").append(c.actorId()).append("\n");
                            chainText.append("Severity: ").append(c.overallSeverity()).append("\n");
                            chainText.append("============================================================\n\n");
                            chainText.append(c.narrative()).append("\n\n");
                            chainText.append("Steps:\n");
                            int step = 1;
                            for (Finding f : c.steps()) {
                                chainText.append("  ").append(step++).append(". [")
                                         .append(f.severity()).append("] ").append(f.title()).append("\n");
                            }
                            chainText.append("\n");
                        }
                    }
                    final String precomputedChains = chainText.toString();

                    // 3. Fast lightweight render on Swing EDT
                    SwingUtilities.invokeLater(() -> {
                        try {
                            applyRenderToEdt(snapshot, chains, precomputedChains);
                        } finally {
                            isUiUpdatePending.set(false);
                        }
                    });
                } catch (Throwable t) {
                    isUiUpdatePending.set(false);
                }
            }, 250, java.util.concurrent.TimeUnit.MILLISECONDS);
        }
    }

    private void applyRenderToEdt(List<Finding> snapshot, List<AttackChain> chains, String precomputedChains) {
        allObservedFindings = new ArrayList<>(snapshot);
        applyMasterFilters();

        // 1. Update Master Tab Header & Pills
        mainTabs.setTitleAt(0, "Findings (" + snapshot.size() + ")");
        for (BugCategory cat : BugCategory.values()) {
            long count = (cat == BugCategory.ALL) ? snapshot.size() :
                snapshot.stream().filter(f -> matchesCategory(f, cat)).count();
            JButton btn = pillButtons.get(cat);
            if (btn != null) btn.setText(cat.label() + " (" + count + ")");
        }

        // 2. Update File Findings Count
        updateFileTabCount();

        // 3. Update Attack Chains
        cachedAttackChainsCount = chains.size();
        mainTabs.setTitleAt(3, "Attack Chains (" + chains.size() + ")");
        chainsArea.setText(precomputedChains);
        chainsArea.setCaretPosition(0);

        // 4. Update Status Bar
        long critical = snapshot.stream().filter(f -> f.severity() == Severity.CRITICAL).count();
        long high     = snapshot.stream().filter(f -> f.severity() == Severity.HIGH).count();

        String ts = TS_FMT.format(Instant.now());
        statusLabel.setForeground(snapshot.isEmpty() ? BURP_MUTED : (critical > 0 ? SEV_CRITICAL : SEV_HIGH));
        statusLabel.setText("[" + ts + "] " + snapshot.size() + " finding(s) | "
            + critical + " critical, " + high + " high | "
            + chains.size() + " attack chain(s) | "
            + engine.actorGraphs().size() + " actor(s)");

        if (!snapshot.isEmpty() && masterTable != null && masterTable.getSelectedRow() < 0 && masterTable.getRowCount() > 0) {
            masterTable.setRowSelectionInterval(0, 0);
        }

        updateDashboardMetrics();
    }

    private void updateDashboardMetrics() {
        List<Finding> invList = allObservedFindings != null ? allObservedFindings : List.of();
        List<FileFinding> fileList = engine.fileAnalyzer() != null ? engine.fileAnalyzer().findings() : List.of();

        long crit = invList.stream().filter(f -> f.severity() == Severity.CRITICAL).count()
            + fileList.stream().filter(ff -> ff.severity() == Severity.CRITICAL).count();
        long high = invList.stream().filter(f -> f.severity() == Severity.HIGH).count()
            + fileList.stream().filter(ff -> ff.severity() == Severity.HIGH).count();
        long total = invList.size() + fileList.size();
        long probesSent = EngineConfig.getActiveProbesSent();
        long exploitsConfirmed = EngineConfig.getActiveExploitsConfirmed();

        statTotalVal.setText(String.valueOf(total));
        statCritVal.setText(String.valueOf(crit));
        statHighVal.setText(String.valueOf(high));
        statChainsVal.setText(String.valueOf(cachedAttackChainsCount));
        statProbesVal.setText(String.valueOf(probesSent));
        statExploitsVal.setText(String.valueOf(exploitsConfirmed));
        statActorsVal.setText(String.valueOf(engine.actorGraphs().size()));
        statTokensVal.setText(String.valueOf(engine.tokenTracker().all().size()));
    }

    private void exportHtmlReport() {
        List<Finding> rawFindings = currentFindings();
        final List<Finding> findings = rawFindings.isEmpty() ? engine.reevaluate() : rawFindings;
        List<FileFinding> fileFindings = engine.fileAnalyzer().findings();
        List<AttackChain> chains   = engine.correlateChains(findings);

        JFileChooser chooser = new JFileChooser();
        chooser.setSelectedFile(new java.io.File("roletrace-v3-security-report.html"));
        if (chooser.showSaveDialog(root) != JFileChooser.APPROVE_OPTION) return;

        try (FileWriter w = new FileWriter(chooser.getSelectedFile())) {
            w.write(new ReportGenerator().renderHtmlReport(findings, fileFindings, chains));
            statusLabel.setText("HTML Report exported: " + chooser.getSelectedFile().getName());
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(root, "Export failed: " + ex.getMessage(), "Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void exportMarkdownReport() {
        List<Finding> rawFindings = currentFindings();
        final List<Finding> findings = rawFindings.isEmpty() ? engine.reevaluate() : rawFindings;
        List<FileFinding> fileFindings = engine.fileAnalyzer().findings();
        List<AttackChain> chains   = engine.correlateChains(findings);

        JFileChooser chooser = new JFileChooser();
        chooser.setSelectedFile(new java.io.File("roletrace-v3-report.md"));
        if (chooser.showSaveDialog(root) != JFileChooser.APPROVE_OPTION) return;

        try (FileWriter w = new FileWriter(chooser.getSelectedFile())) {
            w.write(new ReportGenerator().renderMarkdown(findings, fileFindings, chains));
            statusLabel.setText("Markdown Report exported: " + chooser.getSelectedFile().getName());
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(root, "Export failed: " + ex.getMessage(), "Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void exportJsonReport() {
        List<Finding> rawFindings = currentFindings();
        final List<Finding> findings = rawFindings.isEmpty() ? engine.reevaluate() : rawFindings;
        List<FileFinding> fileFindings = engine.fileAnalyzer().findings();
        List<AttackChain> chains   = engine.correlateChains(findings);

        JFileChooser chooser = new JFileChooser();
        chooser.setSelectedFile(new java.io.File("roletrace-v3-findings.json"));
        if (chooser.showSaveDialog(root) != JFileChooser.APPROVE_OPTION) return;

        try (FileWriter w = new FileWriter(chooser.getSelectedFile())) {
            w.write(new ReportGenerator().renderJsonReport(findings, fileFindings, chains));
            statusLabel.setText("JSON Report exported: " + chooser.getSelectedFile().getName());
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(root, "Export failed: " + ex.getMessage(), "Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void clearAll() {
        allObservedFindings.clear();
        findingsModel.setFindings(List.of());
        fileFindingsModel.setFindings(List.of());
        engine.fileAnalyzer().clear();
        masterRequestArea.setText("");
        masterResponseArea.setText("");
        masterPocArea.setText("");
        masterBountyArea.setText("");
        masterAdvisoryArea.setText("");
        chainsArea.setText("Cleared. Waiting for new authentication traffic.");
        activeProbeResults.clear();
        activeProbeModel.setRowCount(0);
        probeRequestArea.setText("");
        probeResponseArea.setText("");

        mainTabs.setTitleAt(0, "Findings (0)");
        mainTabs.setTitleAt(1, "Secrets & Client Hunter (0)");
        mainTabs.setTitleAt(3, "Attack Chains (0)");

        updateDashboardMetrics();
        statusLabel.setForeground(BURP_MUTED);
        statusLabel.setText("Cleared. Ready for live traffic.");
    }

    private void updateTelegramStatus() {
        boolean ok = engine.telegram().isConfigured();
        telegramStatus.setText(ok ? "Telegram: Online" : "Telegram: Disabled");
        telegramStatus.setForeground(ok ? SEV_LOW : BURP_MUTED);
    }

    // =========================================================================
    // Burp Suite Repeater / Intruder / cURL Action Helpers
    // =========================================================================

    private void dispatchFindingToRepeater(Finding f) {
        if (f == null || f.evidence().isEmpty()) {
            JOptionPane.showMessageDialog(root, "Select a finding with valid HTTP evidence first.", "RoleTrace", JOptionPane.WARNING_MESSAGE);
            return;
        }
        String rawReq = f.evidence().get(0).formattedRequest();
        String title = "RoleTrace: " + f.title();
        if (burpHandler != null) {
            burpHandler.sendToRepeater(rawReq, title);
            statusLabel.setText("Sent to Burp Repeater: " + title);
        } else {
            copyToClipboard(rawReq);
            JOptionPane.showMessageDialog(root, "Raw request copied to clipboard!\n(Standalone mode: Burp Repeater not connected)", "Burp Action", JOptionPane.INFORMATION_MESSAGE);
        }
    }

    private void dispatchFindingToIntruder(Finding f) {
        if (f == null || f.evidence().isEmpty()) {
            JOptionPane.showMessageDialog(root, "Select a finding with valid HTTP evidence first.", "RoleTrace", JOptionPane.WARNING_MESSAGE);
            return;
        }
        String rawReq = f.evidence().get(0).formattedRequest();
        if (burpHandler != null) {
            burpHandler.sendToIntruder(rawReq);
            statusLabel.setText("Sent to Burp Intruder: " + f.title());
        } else {
            copyToClipboard(rawReq);
            JOptionPane.showMessageDialog(root, "Raw request copied to clipboard!\n(Standalone mode: Burp Intruder not connected)", "Burp Action", JOptionPane.INFORMATION_MESSAGE);
        }
    }

    private void copyFindingCurl(Finding f) {
        if (f != null && !f.evidence().isEmpty()) {
            String curl = buildCurlCommand(f.evidence().get(0));
            copyToClipboard(curl);
            statusLabel.setText("cURL command copied to clipboard");
        }
    }

    private String generateBugBountyMarkdown(Finding f) {
        if (f == null) return "# No finding selected.";
        StringBuilder sb = new StringBuilder();
        sb.append("# [Vulnerability Report] ").append(f.title()).append("\n\n");
        sb.append("## Vulnerability Overview\n");
        sb.append("- **Vulnerability Type**: ").append(f.title()).append("\n");
        sb.append("- **Severity**: ").append(f.severity()).append(" (CVSS v3.1: ").append(String.format(Locale.US, "%.1f", f.cvssScore())).append(")\n");
        sb.append("- **Confidence**: ").append(f.confidence()).append("\n");
        sb.append("- **CWE**: ").append(f.cwe()).append("\n");
        sb.append("- **OWASP Category**: ").append(f.owasp()).append("\n\n");

        sb.append("## Affected Asset & Endpoint\n");
        sb.append("- **Target Host**: `").append(f.targetHost()).append("`\n");
        sb.append("- **Endpoint**: `").append(f.primaryMethod()).append(" ").append(f.primaryPath()).append("`\n");
        sb.append("- **Status Code**: `").append(f.primaryStatusCode()).append("`\n\n");

        sb.append("## Technical Description\n");
        sb.append(f.description()).append("\n\n");

        sb.append("## Step-by-Step Reproduction (Kali Linux / Terminal)\n");
        sb.append("Run the following cURL command in your terminal to reproduce the vulnerability:\n\n");
        sb.append("```bash\n");
        String curl = f.evidence().isEmpty() ? "# No evidence exchange recorded" : buildCurlCommand(f.evidence().get(0));
        sb.append(curl).append("\n");
        sb.append("```\n\n");

        sb.append("## Proof of Concept Walkthrough\n");
        sb.append(f.pocSteps()).append("\n\n");

        sb.append("## Remediation Guidance\n");
        sb.append(f.remediation() != null ? f.remediation() : "Implement server-side ownership checks and zero-trust identity verification.").append("\n");
        return sb.toString();
    }

    private void copyBugBountyReport(Finding f) {
        if (f == null) return;
        copyToClipboard(generateBugBountyMarkdown(f));
        statusLabel.setForeground(BURP_ORANGE);
        statusLabel.setText("Ready-to-submit Bug Bounty Report (Markdown) copied to clipboard");
    }

    private String generateFileBountyMarkdown(FileFinding ff) {
        if (ff == null) return "# No finding selected.";
        StringBuilder sb = new StringBuilder();
        sb.append("# [Vulnerability Report] ").append(ff.title()).append("\n\n");
        sb.append("## Vulnerability Overview\n");
        sb.append("- **Vulnerability Type**: ").append(ff.bugClass()).append("\n");
        sb.append("- **Severity**: ").append(ff.severity()).append("\n");
        sb.append("- **Confidence**: ").append(ff.confidence()).append("\n");
        sb.append("- **CWE**: ").append(ff.cwe()).append("\n");
        sb.append("- **OWASP Category**: ").append(ff.owasp()).append("\n\n");

        sb.append("## Affected Asset & Source File\n");
        sb.append("- **Target Host**: `").append(ff.targetHost()).append("`\n");
        sb.append("- **Source File**: `").append(ff.fileUrl()).append("`\n");
        sb.append("- **Line Number**: `").append(ff.lineNumber()).append("`\n\n");

        sb.append("## Technical Description\n");
        sb.append(ff.description()).append("\n\n");

        if (ff.extractedSecret() != null && !ff.extractedSecret().isBlank()) {
            sb.append("## Exposed Credential / Secret\n");
            sb.append("```\n").append(ff.extractedSecret()).append("\n```\n\n");
        }

        sb.append("## Vulnerable Code Snippet\n");
        sb.append("```javascript\n").append(ff.matchedSnippet()).append("\n```\n\n");

        sb.append("## Proof of Concept / Reproduction Steps\n");
        sb.append(ff.exploitPoc()).append("\n\n");

        sb.append("## Terminal Reproduction (Kali cURL)\n");
        sb.append("```bash\n");
        sb.append(TelegramAlertService.buildFileCurl(ff, ff.targetHost())).append("\n");
        sb.append("```\n\n");

        sb.append("## Remediation Guidance\n");
        sb.append("1. Never enforce authorization or authentication validation on the client side.\n");
        sb.append("2. Invalidate any leaked credentials immediately and rotate API keys.\n");
        sb.append("3. Enforce strict server-side session checks on every API request.\n");
        return sb.toString();
    }

    private void copyFileBountyReport(FileFinding ff) {
        if (ff == null) return;
        copyToClipboard(generateFileBountyMarkdown(ff));
        statusLabel.setForeground(BURP_ORANGE);
        statusLabel.setText("Ready-to-submit Bug Bounty Report (Markdown) copied to clipboard");
    }

    // =========================================================================
    // Mouse Context Menus
    // =========================================================================

    private void addContextMenu(JTable table, java.util.function.Supplier<Finding> findingSupplier) {
        JPopupMenu menu = new JPopupMenu();
        menu.setBackground(BURP_PANEL_BG);
        menu.setBorder(new LineBorder(BURP_BORDER, 1));

        JMenuItem repeaterItem   = styledMenuItem("Send Request to Burp Repeater");
        JMenuItem intruderItem   = styledMenuItem("Send Request to Burp Intruder");
        JMenuItem copyCurlItem   = styledMenuItem("Copy as cURL Command");
        JMenuItem copyBountyItem = styledMenuItem("Copy Bug Bounty Report (Markdown)");
        JMenuItem copyReqItem    = styledMenuItem("Copy Full HTTP Request");
        JMenuItem copyRespItem   = styledMenuItem("Copy Full HTTP Response");
        JMenuItem copyPocItem    = styledMenuItem("Copy PoC Walkthrough");
        JMenuItem copySummItem   = styledMenuItem("Copy Finding Summary");

        repeaterItem.addActionListener(e -> {
            Finding f = findingSupplier.get();
            if (f != null && !f.evidence().isEmpty()) {
                String req = f.evidence().get(0).formattedRequest();
                if (burpHandler != null) burpHandler.sendToRepeater(req, "RoleTrace: " + f.title());
                else copyToClipboard(req);
                statusLabel.setText("Sent to Burp Repeater: " + f.title());
            }
        });

        intruderItem.addActionListener(e -> {
            Finding f = findingSupplier.get();
            if (f != null && !f.evidence().isEmpty()) {
                String req = f.evidence().get(0).formattedRequest();
                if (burpHandler != null) burpHandler.sendToIntruder(req);
                else copyToClipboard(req);
                statusLabel.setText("Sent to Burp Intruder: " + f.title());
            }
        });

        copyCurlItem.addActionListener(e -> {
            Finding f = findingSupplier.get();
            if (f != null && !f.evidence().isEmpty()) {
                copyToClipboard(buildCurlCommand(f.evidence().get(0)));
                statusLabel.setText("cURL command copied to clipboard");
            }
        });

        copyBountyItem.addActionListener(e -> {
            Finding f = findingSupplier.get();
            if (f != null) copyBugBountyReport(f);
        });

        copyReqItem.addActionListener(e -> {
            Finding f = findingSupplier.get();
            if (f != null && !f.evidence().isEmpty()) {
                copyToClipboard(f.evidence().get(0).formattedRequest());
            }
        });

        copyRespItem.addActionListener(e -> {
            Finding f = findingSupplier.get();
            if (f != null && !f.evidence().isEmpty()) {
                copyToClipboard(f.evidence().get(0).formattedResponse());
            }
        });

        copyPocItem.addActionListener(e -> {
            Finding f = findingSupplier.get();
            if (f != null) copyToClipboard(f.pocSteps());
        });

        copySummItem.addActionListener(e -> {
            Finding f = findingSupplier.get();
            if (f != null) {
                copyToClipboard("[" + f.severity() + " / CVSS: " + String.format(Locale.US, "%.1f", f.cvssScore())
                    + "] " + f.title() + "\nActor: " + f.actorId() + "\nCWE: " + f.cwe() + "\n" + f.description());
            }
        });

        menu.add(repeaterItem);
        menu.add(intruderItem);
        menu.addSeparator();
        menu.add(copyCurlItem);
        menu.add(copyBountyItem);
        menu.addSeparator();
        menu.add(copyReqItem);
        menu.add(copyRespItem);
        menu.add(copyPocItem);
        menu.add(copySummItem);

        table.setComponentPopupMenu(menu);

        table.addMouseListener(new MouseAdapter() {
            @Override
            public void mousePressed(MouseEvent e) {
                if (SwingUtilities.isRightMouseButton(e)) {
                    int r = table.rowAtPoint(e.getPoint());
                    if (r >= 0 && r < table.getRowCount()) {
                        table.setRowSelectionInterval(r, r);
                    }
                }
            }
        });
    }

    private void addTextContextMenu(JTextArea area) {
        JPopupMenu menu = new JPopupMenu();
        menu.setBackground(BURP_PANEL_BG);
        menu.setBorder(new LineBorder(BURP_BORDER, 1));

        JMenuItem repeaterItem = styledMenuItem("Send to Burp Repeater");
        JMenuItem intruderItem = styledMenuItem("Send to Burp Intruder");
        JMenuItem copyCurlItem = styledMenuItem("Copy as cURL");
        JMenuItem copySelItem  = styledMenuItem("Copy Selected Text");
        JMenuItem copyAllItem  = styledMenuItem("Copy All Text");

        repeaterItem.addActionListener(e -> {
            String text = (area.getSelectedText() != null && !area.getSelectedText().isBlank())
                ? area.getSelectedText() : area.getText();
            if (text != null && !text.isBlank()) {
                if (burpHandler != null) burpHandler.sendToRepeater(text, "RoleTrace Inspector");
                else copyToClipboard(text);
                statusLabel.setText("Sent to Burp Repeater from Inspector");
            }
        });

        intruderItem.addActionListener(e -> {
            String text = (area.getSelectedText() != null && !area.getSelectedText().isBlank())
                ? area.getSelectedText() : area.getText();
            if (text != null && !text.isBlank()) {
                if (burpHandler != null) burpHandler.sendToIntruder(text);
                else copyToClipboard(text);
                statusLabel.setText("Sent to Burp Intruder from Inspector");
            }
        });

        copyCurlItem.addActionListener(e -> {
            String text = area.getText();
            if (text.startsWith("curl ") || text.startsWith("curl.exe ")) {
                copyToClipboard(text);
            } else if (text.startsWith("GET ") || text.startsWith("POST ") || text.startsWith("PUT ") || text.startsWith("DELETE ") || text.startsWith("PATCH ")) {
                copyToClipboard(rawRequestToCurl(text));
            } else {
                copyToClipboard(text);
            }
            statusLabel.setText("cURL command copied to clipboard");
        });

        copySelItem.addActionListener(e -> {
            String sel = area.getSelectedText();
            if (sel != null && !sel.isBlank()) copyToClipboard(sel);
        });

        copyAllItem.addActionListener(e -> copyToClipboard(area.getText()));

        menu.add(repeaterItem);
        menu.add(intruderItem);
        menu.addSeparator();
        menu.add(copyCurlItem);
        menu.add(copySelItem);
        menu.add(copyAllItem);

        area.setComponentPopupMenu(menu);
    }

    private static String buildCurlCommand(Evidence ev) {
        if (ev == null) return "curl --help";
        StringBuilder curl = new StringBuilder();
        curl.append("curl -i -X ").append(ev.method()).append(" ");
        String host = ev.requestHeaders().getOrDefault("Host", "target.example");
        curl.append("\"http://").append(host).append(ev.path()).append("\"");
        for (var entry : ev.requestHeaders().entrySet()) {
            if (!entry.getKey().equalsIgnoreCase("Host") && !entry.getKey().equalsIgnoreCase("Content-Length")) {
                curl.append(" \\\n  -H \"").append(entry.getKey()).append(": ").append(entry.getValue().replace("\\", "\\\\").replace("\"", "\\\"")).append("\"");
            }
        }
        if (!ev.requestBody().isBlank()) {
            curl.append(" \\\n  --data '").append(ev.requestBody().replace("'", "'\\''")).append("'");
        }
        return curl.toString();
    }

    private static String rawRequestToCurl(String raw) {
        try {
            String[] lines = raw.split("\r?\n");
            if (lines.length == 0) return raw;
            String[] reqLine = lines[0].split("\\s+");
            String method = reqLine.length > 0 ? reqLine[0] : "GET";
            String path = reqLine.length > 1 ? reqLine[1] : "/";
            String host = "localhost";
            Map<String, String> headers = new LinkedHashMap<>();
            int bodyIdx = -1;
            for (int i = 1; i < lines.length; i++) {
                if (lines[i].isBlank()) {
                    bodyIdx = i + 1;
                    break;
                }
                int colon = lines[i].indexOf(':');
                if (colon > 0) {
                    String k = lines[i].substring(0, colon).trim();
                    String v = lines[i].substring(colon + 1).trim();
                    if (k.equalsIgnoreCase("Host")) host = v;
                    else headers.put(k, v);
                }
            }
            StringBuilder curl = new StringBuilder();
            curl.append("curl -i -X ").append(method).append(" \"http://").append(host).append(path).append("\"");
            for (var entry : headers.entrySet()) {
                if (!entry.getKey().equalsIgnoreCase("Content-Length")) {
                    curl.append(" \\\n  -H \"").append(entry.getKey()).append(": ").append(entry.getValue().replace("\"", "\\\"")).append("\"");
                }
            }
            if (bodyIdx > 0 && bodyIdx < lines.length) {
                StringBuilder body = new StringBuilder();
                for (int i = bodyIdx; i < lines.length; i++) body.append(lines[i]).append("\n");
                String b = body.toString().trim();
                if (!b.isBlank()) {
                    curl.append(" \\\n  --data '").append(b.replace("'", "\\'")).append("'");
                }
            }
            return curl.toString();
        } catch (Exception ex) {
            return raw;
        }
    }

    private static JMenuItem styledMenuItem(String text) {
        JMenuItem item = new JMenuItem(text);
        item.setFont(FONT_LABEL);
        item.setForeground(BURP_TEXT);
        item.setBackground(BURP_PANEL_BG);
        item.setBorder(new EmptyBorder(5, 12, 5, 12));
        return item;
    }

    private static void copyToClipboard(String text) {
        if (text == null || text.isBlank()) return;
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(text), null);
    }

    private static JTextArea createCodeArea() {
        JTextArea ta = new JTextArea();
        ta.setEditable(false);
        ta.setBackground(BURP_TABLE_BG);
        ta.setForeground(BURP_TEXT);
        ta.setCaretColor(BURP_ORANGE);
        ta.setFont(FONT_MONO);
        ta.setLineWrap(false);
        ta.setBorder(new EmptyBorder(8, 12, 8, 12));
        return ta;
    }

    private JTextField styledTextField(String initialValue) {
        JTextField tf = new JTextField(initialValue);
        tf.setBackground(BURP_INPUT_BG);
        tf.setForeground(BURP_TEXT);
        tf.setCaretColor(BURP_TEXT);
        tf.setFont(FONT_MONO);
        tf.setBorder(new CompoundBorder(
            new LineBorder(BURP_BORDER, 1),
            new EmptyBorder(4, 8, 4, 8)
        ));
        tf.setMaximumSize(new Dimension(1400, 30));
        return tf;
    }

    private static JButton burpButton(String text, Color bg) {
        JButton btn = new JButton(text);
        btn.setFont(FONT_LABEL);
        btn.setFocusPainted(false);
        btn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        btn.setBorder(new CompoundBorder(
            new LineBorder(BURP_BORDER, 1),
            new EmptyBorder(3, 10, 3, 10)
        ));
        if (bg == BURP_ORANGE) {
            btn.setBackground(BURP_ORANGE);
            btn.setForeground(Color.WHITE);
        } else {
            btn.setBackground(bg);
            btn.setForeground(BURP_TEXT);
        }
        btn.addMouseListener(new MouseAdapter() {
            public void mouseEntered(MouseEvent e) {
                if (bg == BURP_ORANGE) btn.setBackground(RoleTraceTheme.PRIMARY_HOVER);
                else btn.setBackground(BURP_HOVER_BG);
            }
            public void mouseExited(MouseEvent e) {
                btn.setBackground(bg);
            }
        });
        return btn;
    }

    private static JPanel sectionHeader(String title, Component... rightActions) {
        JPanel p = new JPanel(new BorderLayout());
        p.setBackground(BURP_PANEL_BG);
        p.setBorder(new CompoundBorder(
            new MatteBorder(0, 0, 1, 0, BURP_BORDER),
            new EmptyBorder(4, 12, 4, 12)
        ));
        JLabel lbl = new JLabel(title);
        lbl.setFont(FONT_HEADER);
        lbl.setForeground(BURP_MUTED);
        p.add(lbl, BorderLayout.WEST);

        if (rightActions != null && rightActions.length > 0) {
            JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
            right.setOpaque(false);
            for (Component c : rightActions) right.add(c);
            p.add(right, BorderLayout.EAST);
        }
        return p;
    }

    private static JScrollPane darkScrollPane(Component c) {
        JScrollPane sp = new JScrollPane(c);
        sp.setBackground(BURP_BG);
        sp.getViewport().setBackground(BURP_TABLE_BG);
        sp.setBorder(null);
        return sp;
    }

    private static JPanel statCard(String title, JLabel valLbl, Color accent, String subtitle) {
        JPanel card = new JPanel(new BorderLayout(0, 4));
        card.setBackground(BURP_PANEL_BG);
        card.setBorder(new CompoundBorder(
            new LineBorder(BURP_BORDER, 1),
            new EmptyBorder(10, 14, 10, 14)
        ));

        JLabel titleLbl = new JLabel(title);
        titleLbl.setFont(FONT_HEADER);
        titleLbl.setForeground(BURP_MUTED);

        valLbl.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 22));
        valLbl.setForeground(accent);

        JLabel subLbl = new JLabel(subtitle);
        subLbl.setFont(FONT_HEADER);
        subLbl.setForeground(BURP_MUTED);

        card.add(titleLbl, BorderLayout.NORTH);
        card.add(valLbl,   BorderLayout.CENTER);
        card.add(subLbl,   BorderLayout.SOUTH);
        return card;
    }

    private List<Finding> currentFindings() {
        return allObservedFindings;
    }

    // ---- Findings Severity & CVSS Color Row Renderer ----
    private static final class SeverityRowRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value,
                boolean isSelected, boolean hasFocus, int row, int column) {
            Component c = super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
            if (c instanceof JLabel label) {
                int modelRow = table.convertRowIndexToModel(row);
                if (table.getModel() instanceof FindingsTableModel model) {
                    if (modelRow >= 0 && modelRow < model.getRowCount()) {
                        Finding f = model.findingAt(modelRow);
                        if (f != null) {
                            Color sevColor = switch (f.severity()) {
                                case CRITICAL -> SEV_CRITICAL;
                                case HIGH     -> SEV_HIGH;
                                case MEDIUM   -> SEV_MEDIUM;
                                case LOW      -> SEV_LOW;
                                case INFO     -> SEV_INFO;
                            };
                            label.setBackground(isSelected ? BURP_SELECTION : BURP_TABLE_BG);
                            label.setBorder(new EmptyBorder(3, 6, 3, 6));
                            label.setFont(FONT_LABEL);

                            if (column == 0) { // Target Host
                                label.setForeground(BURP_TEXT);
                            } else if (column == 1) { // Method
                                label.setForeground(RoleTraceTheme.ACCENT_BLUE);
                                label.setFont(FONT_BOLD);
                            } else if (column == 2) { // Path
                                label.setForeground(BURP_TEXT);
                            } else if (column == 3) { // Status
                                String st = f.primaryStatusCode();
                                if (st.startsWith("2")) label.setForeground(RoleTraceTheme.OK_GREEN);
                                else if (st.startsWith("3")) label.setForeground(SEV_INFO);
                                else label.setForeground(BURP_MUTED);
                                label.setFont(FONT_BOLD);
                            } else if (column == 4) { // Severity
                                label.setForeground(sevColor);
                                label.setFont(FONT_BOLD);
                            } else if (column == 5) { // CVSS Score
                                label.setForeground(sevColor);
                                label.setFont(FONT_BOLD);
                            } else if (column == 6) { // Confidence
                                label.setForeground(f.confidence() == Confidence.CONFIRMED ? RoleTraceTheme.OK_GREEN : BURP_MUTED);
                                label.setFont(FONT_BOLD);
                            } else if (column == 7) { // Vulnerability Title
                                label.setForeground(BURP_TEXT);
                            } else {
                                label.setForeground(BURP_MUTED);
                            }
                        }
                    }
                }
            }
            return c;
        }
    }

    // ---- File Findings Color Row Renderer ----
    private static final class FileSeverityRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value,
                boolean isSelected, boolean hasFocus, int row, int column) {
            Component c = super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
            if (c instanceof JLabel label) {
                int modelRow = table.convertRowIndexToModel(row);
                if (table.getModel() instanceof FileFindingsTableModel model) {
                    FileFinding ff = model.findingAt(modelRow);
                    if (ff != null) {
                        Color sevColor = switch (ff.severity()) {
                            case CRITICAL -> SEV_CRITICAL;
                            case HIGH     -> SEV_HIGH;
                            case MEDIUM   -> SEV_MEDIUM;
                            case LOW      -> SEV_LOW;
                            case INFO     -> SEV_INFO;
                        };
                        label.setBackground(isSelected ? BURP_SELECTION : BURP_TABLE_BG);
                        label.setBorder(new EmptyBorder(3, 6, 3, 6));
                        label.setFont(FONT_LABEL);

                        if (column == 0) { // Target Host
                            label.setForeground(BURP_TEXT);
                        } else if (column == 1) { // Risk
                            label.setForeground(sevColor);
                            label.setFont(FONT_BOLD);
                        } else if (column == 2) { // Confidence
                            label.setForeground(ff.isCritical100Percent() ? RoleTraceTheme.OK_GREEN : BURP_MUTED);
                            label.setFont(FONT_BOLD);
                        } else if (column == 3) { // Bug Class
                            label.setForeground(BURP_TEXT);
                            label.setFont(FONT_BOLD);
                        } else if (column == 4) { // Leaked Secret
                            label.setForeground(SEV_CRITICAL);
                            label.setFont(FONT_MONO);
                        } else if (column == 5) { // Source File
                            label.setForeground(BURP_TEXT);
                        } else if (column == 6) { // Line
                            label.setForeground(BURP_MUTED);
                        } else {
                            label.setForeground(BURP_TEXT);
                        }
                    }
                }
            }
            return c;
        }
    }

    // ---- Active Prober Telemetry Custom Cell Renderer ----
    private static final class ActiveProbeRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value,
                boolean isSelected, boolean hasFocus, int row, int column) {
            Component c = super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
            if (c instanceof JLabel label) {
                label.setBackground(isSelected ? BURP_SELECTION : BURP_TABLE_BG);
                label.setBorder(new EmptyBorder(3, 6, 3, 6));
                label.setFont(FONT_LABEL);

                String text = value != null ? value.toString() : "";
                if (column == 0) { // Timestamp
                    label.setForeground(BURP_MUTED);
                    label.setFont(FONT_MONO);
                } else if (column == 1) { // Probe Type
                    label.setForeground(RoleTraceTheme.ACCENT_BLUE);
                    label.setFont(FONT_BOLD);
                } else if (column == 2) { // Target Endpoint
                    label.setForeground(BURP_TEXT);
                    label.setFont(FONT_MONO);
                } else if (column == 3) { // Verdict
                    if (text.contains("CONFIRMED")) {
                        label.setForeground(SEV_CRITICAL);
                        label.setFont(FONT_BOLD);
                    } else if (text.contains("SAFE")) {
                        label.setForeground(RoleTraceTheme.OK_GREEN);
                        label.setFont(FONT_BOLD);
                    } else {
                        label.setForeground(BURP_MUTED);
                    }
                } else { // Details
                    label.setForeground(BURP_MUTED);
                }
            }
            return c;
        }
    }
}
