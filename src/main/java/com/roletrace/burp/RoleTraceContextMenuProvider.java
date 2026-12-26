package com.roletrace.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import com.roletrace.core.RoleTraceEngine;
import com.roletrace.core.model.HttpExchange;

import javax.swing.*;
import java.awt.*;
import java.awt.datatransfer.StringSelection;
import java.util.ArrayList;
import java.util.List;

/**
 * Native Burp Suite Context Menu Provider for RoleTrace.
 *
 * <p>Enables security researchers to right-click any HTTP request/response in Burp Proxy,
 * Logger, Repeater, Intruder, or Target SiteMap and immediately execute:</p>
 * <ul>
 *   <li>Active IDOR / BOLA 3-Way Differential Verification</li>
 *   <li>Active JWT 'alg: none' Signature Bypass Probe</li>
 *   <li>Active OTP Replay Probe</li>
 *   <li>Active CORS Origin Reflection Probe</li>
 *   <li>Multi-Actor Session Tagging (Alice, Bob, Admin)</li>
 *   <li>Instant Kali Linux cURL Command Copy</li>
 *   <li>HackerOne / Bugcrowd Markdown Report Copy</li>
 * </ul>
 */
public final class RoleTraceContextMenuProvider implements ContextMenuItemsProvider {

    private final MontoyaApi            api;
    private final RoleTraceEngine       engine;
    private final MontoyaTrafficAdapter adapter;

    public RoleTraceContextMenuProvider(MontoyaApi api, RoleTraceEngine engine, MontoyaTrafficAdapter adapter) {
        this.api = api;
        this.engine = engine;
        this.adapter = adapter;
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        List<Component> items = new ArrayList<>();

        HttpRequestResponse targetRr = null;
        if (event.messageEditorRequestResponse().isPresent()) {
            targetRr = event.messageEditorRequestResponse().get().requestResponse();
        } else if (!event.selectedRequestResponses().isEmpty()) {
            targetRr = event.selectedRequestResponses().get(0);
        }

        if (targetRr == null || targetRr.request() == null) {
            return items;
        }

        final HttpRequestResponse reqResp = targetRr;

        JMenu rootMenu = new JMenu("RoleTrace");
        rootMenu.setFont(new Font(Font.SANS_SERIF, Font.BOLD, 12));

        // 1. Autonomous Active Probes
        JMenuItem runIdor = new JMenuItem("Run Active IDOR / BOLA Differential Probe");
        runIdor.addActionListener(e -> {
            HttpExchange ex = adapter.toExchange(reqResp, "BURP_CONTEXT_MENU");
            engine.activeVerifier().triggerManualProbe("IDOR", ex, engine);
            api.logging().logToOutput("[RoleTrace] Dispatched Active IDOR Differential Probe for: " + ex.path());
        });

        JMenuItem runJwtNone = new JMenuItem("Run Active JWT 'alg: none' Signature Bypass Probe");
        runJwtNone.addActionListener(e -> {
            HttpExchange ex = adapter.toExchange(reqResp, "BURP_CONTEXT_MENU");
            engine.activeVerifier().triggerManualProbe("JWT", ex, engine);
            api.logging().logToOutput("[RoleTrace] Dispatched Active JWT alg:none Probe for: " + ex.path());
        });

        JMenuItem runOtp = new JMenuItem("Run Active OTP Replay Probe");
        runOtp.addActionListener(e -> {
            HttpExchange ex = adapter.toExchange(reqResp, "BURP_CONTEXT_MENU");
            engine.activeVerifier().triggerManualProbe("OTP", ex, engine);
            api.logging().logToOutput("[RoleTrace] Dispatched Active OTP Replay Probe for: " + ex.path());
        });

        JMenuItem runCors = new JMenuItem("Run Active CORS Reflection Probe");
        runCors.addActionListener(e -> {
            HttpExchange ex = adapter.toExchange(reqResp, "BURP_CONTEXT_MENU");
            engine.activeVerifier().triggerManualProbe("CORS", ex, engine);
            api.logging().logToOutput("[RoleTrace] Dispatched Active CORS Probe for: " + ex.path());
        });

        rootMenu.add(runIdor);
        rootMenu.add(runJwtNone);
        rootMenu.add(runOtp);
        rootMenu.add(runCors);
        rootMenu.addSeparator();

        // 2. Tag Actor Session
        JMenu tagActorMenu = new JMenu("Tag Session as Actor");
        JMenuItem tagAlice = new JMenuItem("Tag as Actor: Alice (Victim)");
        tagAlice.addActionListener(e -> tagExchangeActor(reqResp, "Alice"));

        JMenuItem tagBob = new JMenuItem("Tag as Actor: Bob (Attacker)");
        tagBob.addActionListener(e -> tagExchangeActor(reqResp, "Bob"));

        JMenuItem tagAdmin = new JMenuItem("Tag as Actor: Admin");
        tagAdmin.addActionListener(e -> tagExchangeActor(reqResp, "Admin"));

        JMenuItem tagCustom = new JMenuItem("Custom Actor Alias...");
        tagCustom.addActionListener(e -> {
            String alias = JOptionPane.showInputDialog(null,
                    "Enter Actor Identifier (e.g. UserA, Tenant1, Support):",
                    "RoleTrace Actor Tagging", JOptionPane.QUESTION_MESSAGE);
            if (alias != null && !alias.trim().isEmpty()) {
                tagExchangeActor(reqResp, alias.trim());
            }
        });

        tagActorMenu.add(tagAlice);
        tagActorMenu.add(tagBob);
        tagActorMenu.add(tagAdmin);
        tagActorMenu.add(tagCustom);
        rootMenu.add(tagActorMenu);
        rootMenu.addSeparator();

        // 3. One-click Copy Kali cURL & Bug Bounty Markdown
        JMenuItem copyCurl = new JMenuItem("Copy Terminal Kali cURL");
        copyCurl.addActionListener(e -> {
            HttpExchange ex = adapter.toExchange(reqResp, "BURP_CONTEXT_MENU");
            String curlCmd = ex.toCurl();
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(curlCmd), null);
            api.logging().logToOutput("[RoleTrace] Copied Kali Linux cURL command to clipboard (" + ex.method() + " " + ex.path() + ")");
        });

        JMenuItem copyBounty = new JMenuItem("Copy Bug Bounty Report (Markdown)");
        copyBounty.addActionListener(e -> {
            HttpExchange ex = adapter.toExchange(reqResp, "BURP_CONTEXT_MENU");
            String report = buildBugBountyMarkdown(ex);
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(report), null);
            api.logging().logToOutput("[RoleTrace] Copied Bug Bounty Report markdown to clipboard");
        });

        JMenuItem reevaluate = new JMenuItem("Re-evaluate with Invariant Engine");
        reevaluate.addActionListener(e -> {
            HttpExchange ex = adapter.toExchange(reqResp, "BURP_CONTEXT_MENU");
            engine.ingest(ex);
            engine.reevaluate();
            api.logging().logToOutput("[RoleTrace] Ingested and re-evaluated exchange: " + ex.path());
        });

        rootMenu.add(copyCurl);
        rootMenu.add(copyBounty);
        rootMenu.addSeparator();
        rootMenu.add(reevaluate);

        items.add(rootMenu);
        return items;
    }

    private void tagExchangeActor(HttpRequestResponse reqResp, String actorAlias) {
        HttpExchange ex = adapter.toExchange(reqResp, "BURP_CONTEXT_MENU");
        engine.trafficInterpreter().registerActorAliasForExchange(ex, actorAlias);
        engine.activeVerifier().idorProbe().recordActorCredentials(actorAlias, ex);
        api.logging().logToOutput("[RoleTrace] Session credentials tagged as Actor '" + actorAlias + "' for " + ex.host() + ex.path());
        engine.ingest(ex);
        engine.reevaluate();
    }

    private String buildBugBountyMarkdown(HttpExchange ex) {
        StringBuilder sb = new StringBuilder();
        sb.append("# Vulnerability Report: Access Control / Authorization Flaw\n\n");
        sb.append("## Target Endpoint\n");
        sb.append("- **Host:** `").append(ex.host()).append("`\n");
        sb.append("- **Method:** `").append(ex.method()).append("`\n");
        sb.append("- **Path:** `").append(ex.path()).append("`\n");
        sb.append("- **Severity:** High / Critical\n");
        sb.append("- **CVSS v3.1:** 8.5 (AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N)\n\n");
        sb.append("## Steps to Reproduce (Terminal Kali cURL)\n");
        sb.append("```bash\n").append(ex.toCurl()).append("\n```\n\n");
        sb.append("## Impact\n");
        sb.append("An authenticated attacker can manipulate resource identifiers or token credentials to gain unauthorized access to victim accounts or sensitive tenant data.\n\n");
        sb.append("## Remediation\n");
        sb.append("Implement strict server-side authorization checks verifying that the requesting actor owns the target object before returning data.\n");
        return sb.toString();
    }
}
