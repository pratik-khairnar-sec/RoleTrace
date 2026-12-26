package com.roletrace.analyzer;

import com.roletrace.core.model.HttpExchange;
import com.roletrace.core.model.Severity;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class FileAnalyzerEngineTest {

    private FileAnalyzerEngine engine;

    @BeforeEach
    void setUp() {
        engine = new FileAnalyzerEngine();
    }

    @Test
    void detectsClientSide2faBypassInJavaScript() {
        String jsContent = """
            function verifyTwoFactor() {
                var entered = document.getElementById('otpInput').value;
                if (entered === '1234') {
                    localStorage.setItem('2fa_verified', 'true');
                    window.location.href = '/dashboard';
                }
            }
            """;

        HttpExchange ex = HttpExchange.builder()
                .exchangeId("ex-js-1")
                .method("GET")
                .url("http://target.com/assets/auth.js")
                .host("target.com")
                .path("/assets/auth.js")
                .statusCode(200)
                .responseBody(jsContent)
                .timestampMillis(System.currentTimeMillis())
                .toolSource("Proxy")
                .build();

        List<FileFinding> findings = engine.analyze(ex);

        assertFalse(findings.isEmpty(), "Should discover client-side 2FA bypass in JavaScript");
        FileFinding f = findings.stream()
                .filter(x -> x.bugClass().contains("2FA"))
                .findFirst()
                .orElse(null);

        assertNotNull(f);
        assertEquals(Severity.CRITICAL, f.severity());
        assertTrue(f.confidence().contains("100%"));
        assertTrue(f.matchedSnippet().contains("1234"));
    }

    @Test
    void detectsLeakedOtpInJsonResponse() {
        String jsonResponse = """
            {
                "status": "otp_required",
                "message": "OTP sent to registered phone",
                "simulated_otp": "8683"
            }
            """;

        HttpExchange ex = HttpExchange.builder()
                .exchangeId("ex-api-otp")
                .method("POST")
                .url("http://target.com/api/login")
                .host("target.com")
                .path("/api/login")
                .statusCode(200)
                .responseBody(jsonResponse)
                .timestampMillis(System.currentTimeMillis())
                .toolSource("Proxy")
                .build();

        List<FileFinding> findings = engine.analyze(ex);

        assertFalse(findings.isEmpty(), "Should detect leaked OTP in JSON response");
        FileFinding f = findings.stream()
                .filter(x -> x.bugClass().contains("Leaked OTP"))
                .findFirst()
                .orElse(null);

        assertNotNull(f);
        assertEquals(Severity.CRITICAL, f.severity());
        assertTrue(f.title().contains("8683"));
        assertTrue(f.confidence().contains("100%"));
    }

    @Test
    void detectsHardcodedJwtSecretInClientScript() {
        String jsBundle = """
            const config = {
                apiBase: 'https://api.target.com',
                jwt_secret: 'super-secret-key-that-should-never-be-in-frontend-code-1234'
            };
            """;

        HttpExchange ex = HttpExchange.builder()
                .exchangeId("ex-jwt-sec")
                .method("GET")
                .url("http://target.com/bundle.js")
                .host("target.com")
                .path("/bundle.js")
                .statusCode(200)
                .responseBody(jsBundle)
                .timestampMillis(System.currentTimeMillis())
                .toolSource("Proxy")
                .build();

        List<FileFinding> findings = engine.analyze(ex);

        assertFalse(findings.isEmpty(), "Should detect hardcoded JWT secret");
        FileFinding f = findings.stream()
                .filter(x -> x.bugClass().contains("Secret"))
                .findFirst()
                .orElse(null);

        assertNotNull(f);
        assertEquals(Severity.CRITICAL, f.severity());
        assertTrue(f.matchedSnippet().contains("super-secret-key"));
    }

    @Test
    void detectsClientSideRbacGuardBypass() {
        String jsCode = """
            function renderAdminPanel() {
                if (user.role === 'admin') {
                    $('#adminPanel').show();
                }
            }
            """;

        HttpExchange ex = HttpExchange.builder()
                .exchangeId("ex-rbac")
                .method("GET")
                .url("http://target.com/app.js")
                .host("target.com")
                .path("/app.js")
                .statusCode(200)
                .responseBody(jsCode)
                .timestampMillis(System.currentTimeMillis())
                .toolSource("Proxy")
                .build();

        List<FileFinding> findings = engine.analyze(ex);

        assertFalse(findings.isEmpty(), "Should detect client-side role decision");
        FileFinding f = findings.stream()
                .filter(x -> x.bugClass().contains("Role"))
                .findFirst()
                .orElse(null);

        assertNotNull(f);
        assertEquals(Severity.HIGH, f.severity());
        assertTrue(f.matchedSnippet().contains("admin"));
    }

    @Test
    void detectsHiddenAdminEndpointsInJsRouter() {
        String routerCode = """
            const routes = [
                { path: '/home', component: Home },
                { path: '/api/admin/users/export', component: AdminExport },
                { path: '/profile', component: Profile }
            ];
            """;

        HttpExchange ex = HttpExchange.builder()
                .exchangeId("ex-route")
                .method("GET")
                .url("http://target.com/routes.js")
                .host("target.com")
                .path("/routes.js")
                .statusCode(200)
                .responseBody(routerCode)
                .timestampMillis(System.currentTimeMillis())
                .toolSource("Proxy")
                .build();

        List<FileFinding> findings = engine.analyze(ex);

        assertFalse(findings.isEmpty(), "Should detect hidden admin endpoint");
        FileFinding f = findings.stream()
                .filter(x -> x.bugClass().contains("Admin API"))
                .findFirst()
                .orElse(null);

        assertNotNull(f);
        assertTrue(f.title().contains("/api/admin/users/export"));
    }

    @Test
    void skipsBinaryAssetsWithoutFalsePositives() {
        HttpExchange ex = HttpExchange.builder()
                .exchangeId("ex-bin")
                .method("GET")
                .url("http://target.com/logo.png")
                .host("target.com")
                .path("/logo.png")
                .statusCode(200)
                .responseBody("\u0089PNG\r\n\u001a\n\u0000\u0000\u0000\rIHDR...")
                .timestampMillis(System.currentTimeMillis())
                .toolSource("Proxy")
                .build();

        List<FileFinding> findings = engine.analyze(ex);
        assertTrue(findings.isEmpty(), "Binary files should be skipped cleanly");
    }

    @Test
    void detectsGoogleGeminiAndMapsApiKey() {
        String fakeGcpKey = "AIza" + "SyA1234567890abcdefghijklmnopqrstuv";
        String jsContent = "const MAPS_KEY = '" + fakeGcpKey + "';";
        HttpExchange ex = HttpExchange.builder()
                .exchangeId("ex-gcp")
                .method("GET")
                .url("http://target.com/map.js")
                .host("target.com")
                .path("/map.js")
                .statusCode(200)
                .responseBody(jsContent)
                .timestampMillis(System.currentTimeMillis())
                .toolSource("Proxy")
                .build();

        List<FileFinding> findings = engine.analyze(ex);
        assertFalse(findings.isEmpty());
        FileFinding f = findings.stream().filter(x -> x.bugClass().contains("Google")).findFirst().orElse(null);
        assertNotNull(f);
        assertEquals(fakeGcpKey, f.extractedSecret());
        assertTrue(f.exploitPoc().contains("generativelanguage.googleapis.com"));
        assertTrue(f.exploitPoc().contains("maps.googleapis.com"));
    }

    @Test
    void detectsOpenAiApiKey() {
        String fakeOpenAiKey = "sk-" + "proj-abc123456789012345678901234567890123456789012345";
        String jsContent = "const apiKey = '" + fakeOpenAiKey + "';";
        HttpExchange ex = HttpExchange.builder()
                .exchangeId("ex-oai")
                .method("GET")
                .url("http://target.com/ai.js")
                .host("target.com")
                .path("/ai.js")
                .statusCode(200)
                .responseBody(jsContent)
                .timestampMillis(System.currentTimeMillis())
                .toolSource("Proxy")
                .build();

        List<FileFinding> findings = engine.analyze(ex);
        assertFalse(findings.isEmpty());
        FileFinding f = findings.stream().filter(x -> x.bugClass().contains("OpenAI")).findFirst().orElse(null);
        assertNotNull(f);
        assertEquals(fakeOpenAiKey, f.extractedSecret());
        assertTrue(f.exploitPoc().contains("api.openai.com/v1/models"));
    }

    @Test
    void detectsStripeAndGitHubCredentials() {
        String fakeStripe = "sk_" + "live_1234567890abcdefghijklmn";
        String fakeGh = "gh" + "p_abcdefghijklmnopqrstuvwxyz1234567890";
        String content = "const stripe = '" + fakeStripe + "'; const gh = '" + fakeGh + "';";
        HttpExchange ex = HttpExchange.builder()
                .exchangeId("ex-cred")
                .method("GET")
                .url("http://target.com/billing.js")
                .host("target.com")
                .path("/billing.js")
                .statusCode(200)
                .responseBody(content)
                .timestampMillis(System.currentTimeMillis())
                .toolSource("Proxy")
                .build();

        List<FileFinding> findings = engine.analyze(ex);
        assertEquals(2, findings.size());
        assertTrue(findings.stream().anyMatch(x -> x.bugClass().contains("Stripe")));
        assertTrue(findings.stream().anyMatch(x -> x.bugClass().contains("GitHub")));
    }

    @Test
    void detectsGcpServiceAccountKey() {
        String pkHeader = "-----BEGIN " + "RSA PRIVATE KEY-----";
        String pkFooter = "-----END " + "RSA PRIVATE KEY-----";
        String jsonSa = """
            {
              "type": "service_account",
              "project_id": "example-prod-vault",
              "private_key_id": "abcdef123456",
              "private_key": "%s\\nMIIEowIBAAKCAQEA0...\\n%s\\n",
              "client_email": "firebase-adminsdk@example-prod-vault.iam.gserviceaccount.com"
            }
            """.formatted(pkHeader, pkFooter);
        HttpExchange ex = HttpExchange.builder()
                .exchangeId("ex-gcp-sa")
                .method("GET")
                .url("http://target.com/config/sa.json")
                .host("target.com")
                .path("/config/sa.json")
                .statusCode(200)
                .responseBody(jsonSa)
                .timestampMillis(System.currentTimeMillis())
                .toolSource("Proxy")
                .build();

        List<FileFinding> findings = engine.analyze(ex);
        assertFalse(findings.isEmpty(), "Should detect GCP Service Account JSON");
        FileFinding f = findings.stream().filter(x -> x.bugClass().contains("Service Account")).findFirst().orElse(null);
        assertNotNull(f);
        assertEquals(Severity.CRITICAL, f.severity());
        assertTrue(f.exploitPoc().contains("gcloud auth activate-service-account"));
    }

    @Test
    void detectsResponseManipulationGate() {
        String clientJs = "if (response.authenticated === true) { showSecretVault(); }";
        HttpExchange ex = HttpExchange.builder()
                .exchangeId("ex-resp-gate")
                .method("GET")
                .url("http://target.com/static/gate.js")
                .host("target.com")
                .path("/static/gate.js")
                .statusCode(200)
                .responseBody(clientJs)
                .timestampMillis(System.currentTimeMillis())
                .toolSource("Proxy")
                .build();

        List<FileFinding> findings = engine.analyze(ex);
        assertFalse(findings.isEmpty(), "Should detect response manipulation gate");
        FileFinding f = findings.stream().filter(x -> x.bugClass().contains("Response Manipulation")).findFirst().orElse(null);
        assertNotNull(f);
        assertEquals(Severity.HIGH, f.severity());
        assertTrue(f.exploitPoc().contains("Match and Replace"));
    }

    @Test
    void detectsCustomKeywordMatch() {
        FileAnalyzerEngine.setCustomKeywords(List.of("INTERNAL_SECRET_TOKEN_[A-Z0-9]+"));
        String resp = "{\"debug\": \"INTERNAL_SECRET_TOKEN_XYZ9981\"}";
        HttpExchange ex = HttpExchange.builder()
                .exchangeId("ex-custom-key")
                .method("GET")
                .url("http://target.com/debug/vars")
                .host("target.com")
                .path("/debug/vars")
                .statusCode(200)
                .responseBody(resp)
                .timestampMillis(System.currentTimeMillis())
                .toolSource("Proxy")
                .build();

        List<FileFinding> findings = engine.analyze(ex);
        assertFalse(findings.isEmpty(), "Should match user-defined custom pattern");
        FileFinding f = findings.stream().filter(x -> x.bugClass().contains("Custom Signature")).findFirst().orElse(null);
        assertNotNull(f);
        assertEquals("INTERNAL_SECRET_TOKEN_XYZ9981", f.extractedSecret());
    }
}
