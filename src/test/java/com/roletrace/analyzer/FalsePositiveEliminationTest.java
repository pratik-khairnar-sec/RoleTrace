package com.roletrace.analyzer;

import com.roletrace.core.model.*;
import com.roletrace.graph.FlowGraphEngine;
import com.roletrace.interpreter.ArtifactExtractor;
import com.roletrace.interpreter.TrafficInterpreter;
import com.roletrace.invariants.builtin.CorsMisconfigurationInvariant;
import com.roletrace.invariants.builtin.UnauthenticatedResourceAccessInvariant;
import com.roletrace.invariants.builtin.WeakOtpLengthInvariant;
import com.roletrace.tracker.TokenLifecycleTracker;
import com.roletrace.util.ResourceExtractor;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Empirical regression tests verifying that real-world developer traffic, public documentation,
 * CDN media, error codes, and telemetry do NOT trigger false positive security findings.
 */
class FalsePositiveEliminationTest {

    @Test
    @DisplayName("GitHub rendered repository README HTML containing security patterns produces ZERO findings")
    void testGitHubReadmeHtmlProducesZeroFindings() {
        FileAnalyzerEngine engine = new FileAnalyzerEngine();

        String gitHubHtmlBody = """
            <!DOCTYPE html>
            <html lang="en">
            <head><title>RoleTrace Security Scanner - GitHub</title></head>
            <body>
            <div class="repository-content">
                <div class="markdown-body">
                    <h1>RoleTrace - Zero False Positive Engine</h1>
                    <p>RoleTrace checks for the following vulnerabilities in frontend code:</p>
                    <table>
                        <thead><tr><th>Rule</th><th>Pattern Example</th></tr></thead>
                        <tbody>
                            <tr><td>Client 2FA</td><td><code>otp === '1234'</code></td></tr>
                            <tr><td>Storage Gate</td><td><code>localStorage.setItem("2fa_verified", "true")</code></td></tr>
                            <tr><td>Client RBAC</td><td><code>user.role === 'admin'</code></td></tr>
                            <tr><td>Auth Gate</td><td><code>response.success === true</code></td></tr>
                            <tr><td>Azure Leak</td><td><code>DefaultEndpointsProtocol=https;AccountName=myacc;AccountKey=abc;EndpointSuffix=core.windows.net</code></td></tr>
                            <tr><td>Admin Route</td><td><code>"/api/admin/users/delete"</code></td></tr>
                        </tbody>
                    </table>
                </div>
            </div>
            </body>
            </html>
            """;

        HttpExchange ex = HttpExchange.builder()
                .exchangeId("gh-readme-1")
                .method("GET")
                .url("https://github.com/pratik-khairnar-sec/RoleTrace")
                .host("github.com")
                .path("/pratik-khairnar-sec/RoleTrace")
                .responseHeader("Content-Type", "text/html; charset=utf-8")
                .statusCode(200)
                .responseBody(gitHubHtmlBody)
                .build();

        List<FileFinding> findings = engine.analyze(ex);
        assertEquals(0, findings.size(), "GitHub repository documentation rendered in HTML must not trigger any findings");
    }

    @Test
    @DisplayName("ReconForge documentation on GitHub Pages with Google dorks produces ZERO findings")
    void testReconForgeDocumentationProducesZeroFindings() {
        FileAnalyzerEngine engine = new FileAnalyzerEngine();

        String docHtmlBody = """
            <!DOCTYPE html>
            <html>
            <head><title>ReconForge Dorks Guide</title></head>
            <body>
                <pre class="highlight">
                    # Firebase Database Dork:
                    site:firebaseio.com
                    Target URL example: https://target-default-rtdb.firebaseio.com
                    curl -i -s "https://target-default-rtdb.firebaseio.com/.json"
                    Admin panel paths: /admin/
                </pre>
            </body>
            </html>
            """;

        HttpExchange ex = HttpExchange.builder()
                .exchangeId("reconforge-doc-1")
                .method("GET")
                .url("https://pratik-khairnar-sec.github.io/ReconForge/")
                .host("pratik-khairnar-sec.github.io")
                .path("/ReconForge/")
                .responseHeader("Content-Type", "text/html; charset=utf-8")
                .statusCode(200)
                .responseBody(docHtmlBody)
                .build();

        List<FileFinding> findings = engine.analyze(ex);
        assertEquals(0, findings.size(), "Documentation containing placeholder URLs and dorks must not trigger findings");
    }

    @Test
    @DisplayName("API error codes (e.g. code: 88, statusCode: 200) are NOT classified as weak OTPs")
    void testApiErrorCodeNotClassifiedAsOtp() {
        ArtifactExtractor extractor = new ArtifactExtractor();
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();

        // Twitter/X rate limit error JSON: {"errors":[{"code":88,"message":"Rate limit exceeded"}]}
        HttpExchange ex = HttpExchange.builder()
                .exchangeId("x-error-1")
                .method("GET")
                .url("https://api.x.com/1.1/statuses/user_timeline.json")
                .host("api.x.com")
                .path("/1.1/statuses/user_timeline.json")
                .responseHeader("Content-Type", "application/json;charset=utf-8")
                .statusCode(429)
                .responseBody("{\"errors\":[{\"code\":88,\"message\":\"Rate limit exceeded\"}]}")
                .build();

        List<ArtifactExtractor.ExtractedArtifact> artifacts = extractor.extractFromResponse(ex);
        boolean hasOtp = artifacts.stream().anyMatch(a -> a.type == TokenType.OTP_CODE);
        assertFalse(hasOtp, "API numeric error code '88' must not be classified as an OTP");

        graphEngine.ingest(interpreter.interpret(ex, FlowState.ANONYMOUS));
        List<Finding> otpFindings = new WeakOtpLengthInvariant().evaluate(graphEngine.forActor("anonymous"), tracker);
        assertEquals(0, otpFindings.size(), "Error code must never trigger WeakOtpLengthInvariant");
    }

    @Test
    @DisplayName("Legitimate parent/subdomain CORS (e.g. x.com on api.x.com) is NOT flagged as untrusted origin")
    void testLegitimateSubdomainCorsNotFlagged() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();

        HttpExchange ex = HttpExchange.builder()
                .exchangeId("x-cors-1")
                .method("GET")
                .url("https://api.x.com/2/users/me")
                .host("api.x.com")
                .path("/2/users/me")
                .requestHeader("Origin", "https://x.com")
                .requestHeader("X-RoleTrace-Actor", "user-123")
                .statusCode(200)
                .responseHeader("Access-Control-Allow-Origin", "https://x.com")
                .responseHeader("Access-Control-Allow-Credentials", "true")
                .responseBody("{\"data\":{\"id\":\"123\",\"username\":\"tester\"}}")
                .build();

        graphEngine.ingest(interpreter.interpret(ex, FlowState.AUTHENTICATED));
        List<Finding> findings = new CorsMisconfigurationInvariant().evaluate(graphEngine.forActor("user-123"), tracker);
        assertEquals(0, findings.size(), "CORS between x.com and api.x.com must be recognized as same root domain and ignored");
    }

    @Test
    @DisplayName("LinkedIn CDN media profile photos with query params are NOT flagged as IDOR")
    void testCdnMediaPhotosNotFlaggedAsIdor() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();

        HttpExchange ex = HttpExchange.builder()
                .exchangeId("licdn-media-1")
                .method("GET")
                .url("https://media.licdn.com/dms/image/v2/D4D03AQE/profile-displayphoto-shrink_100_100/0/1594935516692?e=1762387200&v=beta&t=xyz")
                .host("media.licdn.com")
                .path("/dms/image/v2/D4D03AQE/profile-displayphoto-shrink_100_100/0/1594935516692?e=1762387200&v=beta&t=xyz")
                .requestHeader("Sec-Fetch-Dest", "image")
                .responseHeader("Content-Type", "image/jpeg")
                .statusCode(200)
                .responseBody("BINARY_IMAGE_DATA")
                .build();

        graphEngine.ingest(interpreter.interpret(ex, FlowState.ANONYMOUS));
        List<Finding> findings = new UnauthenticatedResourceAccessInvariant().evaluate(graphEngine.forActor("anonymous"), tracker);
        assertEquals(0, findings.size(), "CDN image with query parameters and Content-Type: image/jpeg must not trigger pre-auth IDOR");
    }

    @Test
    @DisplayName("Datadog RUM telemetry beacons are ignored by ResourceExtractor")
    void testTelemetryBeaconsIgnored() {
        HttpExchange ex = HttpExchange.builder()
                .exchangeId("rum-beacon-1")
                .method("POST")
                .url("https://api.github.com/_private/browser/rum")
                .host("api.github.com")
                .path("/_private/browser/rum")
                .statusCode(200)
                .responseBody("{\"status\":\"ok\"}")
                .build();

        List<ResourceExtractor.ExtractedResource> resources = ResourceExtractor.extract(ex);
        assertEquals(0, resources.size(), "Datadog / browser RUM telemetry routes must never be extracted as IDOR candidates");
    }

    @Test
    @DisplayName("Static JS asset requests on CDNs do not trigger TokenEntropyInvariant")
    void testStaticJsAssetsDoNotTriggerTokenEntropyInvariant() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();

        HttpExchange ex = HttpExchange.builder()
                .exchangeId("tw-debug-js")
                .method("GET")
                .url("https://abs.twimg.com/x-web/xcalls/embed/123/assets/debug-settings.js")
                .host("abs.twimg.com")
                .path("/x-web/xcalls/embed/123/assets/debug-settings.js")
                .requestHeader("Cookie", "guest_id=v1%3A12345; personalization_id=\"v1_abc=\"")
                .statusCode(200)
                .responseBody("console.log('debug');")
                .build();

        graphEngine.ingest(interpreter.interpret(ex, FlowState.ANONYMOUS));
        List<Finding> findings = new com.roletrace.invariants.builtin.TokenEntropyInvariant().evaluate(graphEngine.forActor("anonymous"), tracker);
        assertEquals(0, findings.size(), "Static JS asset requests with tracking cookies must not trigger low entropy findings");
    }

    @Test
    @DisplayName("Marketing tracking tags (mdt.js) do not trigger SensitiveTokenInUrl")
    void testMarketingTagUrlsDoNotTriggerSensitiveTokenInUrl() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();

        HttpExchange ex = HttpExchange.builder()
                .exchangeId("li-mdt")
                .method("GET")
                .url("https://merchantpool1.linkedin.com/mdt.js?session_id=d3654974-17cc-48d6-8771-aec9e2126fe9&instanceId=fb6bbd47")
                .host("merchantpool1.linkedin.com")
                .path("/mdt.js")
                .statusCode(200)
                .responseBody("console.log('tag');")
                .build();

        graphEngine.ingest(interpreter.interpret(ex, FlowState.ANONYMOUS));
        List<Finding> findings = new com.roletrace.invariants.builtin.SensitiveTokenInUrlInvariant().evaluate(graphEngine.forActor("anonymous"), tracker);
        assertEquals(0, findings.size(), "Marketing tag script with tracking session_id in query string must not trigger SensitiveTokenInUrl");
    }

    @Test
    @DisplayName("Cloudflare bot challenge script (/cdn-cgi/challenge-platform) does not trigger SessionFixation")
    void testCloudflareBotChallengeDoesNotTriggerSessionFixation() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();

        HttpExchange ex = HttpExchange.builder()
                .exchangeId("cf-challenge-1")
                .method("GET")
                .url("https://x.com/cdn-cgi/challenge-platform/scripts/jsd/api.js?onload=jsdOnload")
                .host("x.com")
                .path("/cdn-cgi/challenge-platform/scripts/jsd/api.js")
                .statusCode(200)
                .responseBody("window.turnstile = {};")
                .build();

        AuthEvent event = interpreter.interpret(ex, FlowState.ANONYMOUS);
        assertNotEquals(AuthEventType.OTP_CHALLENGE_ISSUED, event.type(), "Cloudflare bot challenge must not be classified as OTP challenge");

        graphEngine.ingest(event);
        List<Finding> findings = new com.roletrace.invariants.builtin.SessionFixationInvariant().evaluate(graphEngine.forActor("anonymous"), tracker);
        assertEquals(0, findings.size(), "Cloudflare script must not trigger SessionFixation");
    }

    @Test
    @DisplayName("Telemetry collector endpoints do not trigger CORS misconfiguration")
    void testTelemetryCollectorDoesNotTriggerCorsMisconfiguration() {
        TokenLifecycleTracker tracker = new TokenLifecycleTracker();
        TrafficInterpreter interpreter = new TrafficInterpreter(tracker);
        FlowGraphEngine graphEngine = new FlowGraphEngine();

        HttpExchange ex = HttpExchange.builder()
                .exchangeId("gh-collect-cors")
                .method("POST")
                .url("https://collector.github.com/github/collect")
                .host("collector.github.com")
                .path("/github/collect")
                .requestHeader("Origin", "https://github.com")
                .responseHeader("Access-Control-Allow-Origin", "*")
                .responseHeader("Access-Control-Allow-Credentials", "true")
                .statusCode(204)
                .build();

        graphEngine.ingest(interpreter.interpret(ex, FlowState.ANONYMOUS));
        List<Finding> findings = new CorsMisconfigurationInvariant().evaluate(graphEngine.forActor("anonymous"), tracker);
        assertEquals(0, findings.size(), "Telemetry collector endpoints must not trigger CORS misconfiguration findings");
    }

    @Test
    @DisplayName("Source maps on public developer CDNs (githubassets.com) are not flagged as exposure")
    void testGithubAssetsSourceMapsNotFlaggedAsExposure() {
        FileAnalyzerEngine engine = new FileAnalyzerEngine();

        HttpExchange ex = HttpExchange.builder()
                .exchangeId("gh-asset-1")
                .method("GET")
                .url("https://github.githubassets.com/assets/app.js")
                .host("github.githubassets.com")
                .path("/assets/app.js")
                .responseHeader("Content-Type", "application/javascript")
                .statusCode(200)
                .responseBody("var a = 1;\n//# sourceMappingURL=app.js.map")
                .build();

        List<FileFinding> findings = engine.analyze(ex);
        assertEquals(0, findings.size(), "Source maps on githubassets.com must not be flagged");
    }
}
