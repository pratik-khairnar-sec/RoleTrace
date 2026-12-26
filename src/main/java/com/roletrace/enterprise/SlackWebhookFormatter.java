package com.roletrace.enterprise;

import com.roletrace.core.model.Finding;

/**
 * Module 7: Formats redacted Slack Block Kit & Microsoft Teams webhook payloads.
 * No webhook URL is hardcoded or transmitted automatically.
 */
public final class SlackWebhookFormatter {

    private SlackWebhookFormatter() {}

    public static String toSlackBlockKit(Finding f) {
        String header = "[" + f.severity() + "] " + f.title();
        String details = "*Host:* `" + f.targetHost() + "`\n"
            + "*Endpoint:* `" + f.primaryMethod() + " " + RouteNormalizer.normalize(f.primaryPath()) + "`\n"
            + "*CWE / OWASP:* " + f.cwe() + " · " + f.owasp() + "\n"
            + "*CVSS:* " + f.cvssScore() + " · *Invariant:* `" + f.invariantId() + "`";
        return "{\n"
            + "  \"blocks\": [\n"
            + "    {\"type\": \"header\", \"text\": {\"type\": \"plain_text\", \"text\": " + JsonUtil.quote(header) + "}},\n"
            + "    {\"type\": \"section\", \"text\": {\"type\": \"mrkdwn\", \"text\": " + JsonUtil.quote(details) + "}},\n"
            + "    {\"type\": \"section\", \"text\": {\"type\": \"mrkdwn\", \"text\": " + JsonUtil.quote(EvidenceRedactor.redact(f.description())) + "}}\n"
            + "  ]\n"
            + "}\n";
    }

    public static String toTeamsAdaptiveCard(Finding f) {
        String summary = "[" + f.severity() + "] " + f.title() + " — " + f.targetHost() + RouteNormalizer.normalize(f.primaryPath());
        return "{\n"
            + "  \"@type\": \"MessageCard\",\n"
            + "  \"@context\": \"http://schema.org/extensions\",\n"
            + "  \"summary\": " + JsonUtil.quote(summary) + ",\n"
            + "  \"title\": " + JsonUtil.quote(summary) + ",\n"
            + "  \"text\": " + JsonUtil.quote(EvidenceRedactor.redact(f.description())) + "\n"
            + "}\n";
    }
}
