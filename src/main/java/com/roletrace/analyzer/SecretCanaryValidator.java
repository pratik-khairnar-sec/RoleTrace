package com.roletrace.analyzer;

import com.roletrace.core.EngineConfig;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;

/**
 * Autonomous Secret Canary Validator for RoleTrace.
 *
 * <p>Safely tests exposed API credentials using non-destructive, read-only API requests
 * (e.g. {@code /v1/models}, {@code /user}, {@code /v1/charges?limit=1}) to eliminate false positives
 * and empirically prove whether a discovered secret is actively live and exploitable.</p>
 */
public final class SecretCanaryValidator {

    private static final Duration TIMEOUT = Duration.ofSeconds(3);
    private static final HttpClient client = HttpClient.newBuilder()
            .connectTimeout(TIMEOUT)
            .followRedirects(HttpClient.Redirect.NORMAL)
            .build();

    public record CanaryResult(
            boolean performed,
            boolean isValid,
            String service,
            String details
    ) {
        public static CanaryResult skipped(String service) {
            return new CanaryResult(false, false, service, "Canary validation skipped (offline/disabled)");
        }

        public static CanaryResult success(String service, String details) {
            return new CanaryResult(true, true, service, details);
        }

        public static CanaryResult failed(String service, String details) {
            return new CanaryResult(true, false, service, details);
        }
    }

    /** Validates an OpenAI API key via read-only GET /v1/models */
    public static CanaryResult validateOpenAiKey(String apiKey) {
        if (!EngineConfig.isSecretCanaryValidationEnabled()) {
            return CanaryResult.skipped("OpenAI");
        }
        try {
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create("https://api.openai.com/v1/models"))
                    .header("Authorization", "Bearer " + apiKey)
                    .timeout(TIMEOUT)
                    .GET()
                    .build();

            HttpResponse<String> resp = client.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() == 200) {
                return CanaryResult.success("OpenAI", "Active key verified: /v1/models returned HTTP 200");
            } else if (resp.statusCode() == 401) {
                return CanaryResult.failed("OpenAI", "Invalid or revoked key: returned HTTP 401 Unauthorized");
            }
        } catch (Exception e) {
            // Ignore network or timeout errors
        }
        return CanaryResult.skipped("OpenAI");
    }

    /** Validates a GitHub token via read-only GET /user */
    public static CanaryResult validateGitHubToken(String token) {
        if (!EngineConfig.isSecretCanaryValidationEnabled()) {
            return CanaryResult.skipped("GitHub");
        }
        try {
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create("https://api.github.com/user"))
                    .header("Authorization", "Bearer " + token)
                    .header("User-Agent", "ROLETRACE-Security-Research")
                    .timeout(TIMEOUT)
                    .GET()
                    .build();

            HttpResponse<String> resp = client.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() == 200) {
                String body = resp.body();
                String login = "authenticated-user";
                if (body != null && body.contains("\"login\":")) {
                    int idx = body.indexOf("\"login\":");
                    int quote1 = body.indexOf('"', idx + 8);
                    int quote2 = body.indexOf('"', quote1 + 1);
                    if (quote1 > 0 && quote2 > quote1) {
                        login = body.substring(quote1 + 1, quote2);
                    }
                }
                return CanaryResult.success("GitHub", "Active token verified for user '" + login + "' (HTTP 200)");
            } else if (resp.statusCode() == 401) {
                return CanaryResult.failed("GitHub", "Invalid or revoked token: returned HTTP 401 Unauthorized");
            }
        } catch (Exception e) {
            // Ignore network or timeout errors
        }
        return CanaryResult.skipped("GitHub");
    }

    /** Validates a Stripe Secret Key via read-only GET /v1/charges?limit=1 */
    public static CanaryResult validateStripeKey(String secretKey) {
        if (!EngineConfig.isSecretCanaryValidationEnabled()) {
            return CanaryResult.skipped("Stripe");
        }
        try {
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create("https://api.stripe.com/v1/charges?limit=1"))
                    .header("Authorization", "Bearer " + secretKey)
                    .timeout(TIMEOUT)
                    .GET()
                    .build();

            HttpResponse<String> resp = client.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() == 200) {
                return CanaryResult.success("Stripe", "Active live secret key verified: charges API returned HTTP 200");
            } else if (resp.statusCode() == 401) {
                return CanaryResult.failed("Stripe", "Invalid key: returned HTTP 401 Unauthorized");
            }
        } catch (Exception e) {
            // Ignore network or timeout errors
        }
        return CanaryResult.skipped("Stripe");
    }

    /** Validates a Google Gemini API Key via read-only GET /v1beta/models */
    public static CanaryResult validateGoogleGeminiKey(String apiKey) {
        if (!EngineConfig.isSecretCanaryValidationEnabled()) {
            return CanaryResult.skipped("Google Gemini");
        }
        try {
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create("https://generativelanguage.googleapis.com/v1beta/models?key=" + apiKey))
                    .timeout(TIMEOUT)
                    .GET()
                    .build();

            HttpResponse<String> resp = client.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() == 200) {
                return CanaryResult.success("Google Gemini", "Unrestricted Gemini AI key verified: models API returned HTTP 200");
            } else if (resp.statusCode() == 400 || resp.statusCode() == 403) {
                return CanaryResult.failed("Google Gemini", "Restricted or invalid for Gemini API: returned HTTP " + resp.statusCode());
            }
        } catch (Exception e) {
            // Ignore network or timeout errors
        }
        return CanaryResult.skipped("Google Gemini");
    }

    /**
     * Validates AWS IAM Access Key + Secret Key pair via non-destructive AWS STS GetCallerIdentity.
     */
    public static CanaryResult validateAwsCredentials(String accessKeyId, String secretAccessKey) {
        if (!EngineConfig.isSecretCanaryValidationEnabled()) {
            return CanaryResult.skipped("AWS");
        }
        if (accessKeyId == null || secretAccessKey == null || accessKeyId.isBlank() || secretAccessKey.isBlank()) {
            return CanaryResult.skipped("AWS");
        }
        try {
            String region = "us-east-1";
            String service = "sts";
            String host = "sts.amazonaws.com";
            String endpoint = "https://" + host + "/";

            ZonedDateTime now = ZonedDateTime.now(ZoneOffset.UTC);
            String amzDate = now.format(DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'"));
            String dateStamp = now.format(DateTimeFormatter.ofPattern("yyyyMMdd"));

            String canonicalUri = "/";
            String canonicalQuery = "Action=GetCallerIdentity&Version=2011-06-15";
            String canonicalHeaders = "host:" + host + "\n" + "x-amz-date:" + amzDate + "\n";
            String signedHeaders = "host;x-amz-date";
            String payloadHash = sha256Hex("");

            String canonicalRequest = "POST\n" + canonicalUri + "\n" + canonicalQuery + "\n"
                    + canonicalHeaders + "\n" + signedHeaders + "\n" + payloadHash;

            String algorithm = "AWS4-HMAC-SHA256";
            String credentialScope = dateStamp + "/" + region + "/" + service + "/aws4_request";
            String stringToSign = algorithm + "\n" + amzDate + "\n" + credentialScope + "\n" + sha256Hex(canonicalRequest);

            byte[] kSecret = ("AWS4" + secretAccessKey).getBytes(StandardCharsets.UTF_8);
            byte[] kDate = hmacSha256(kSecret, dateStamp);
            byte[] kRegion = hmacSha256(kDate, region);
            byte[] kService = hmacSha256(kRegion, service);
            byte[] kSigning = hmacSha256(kService, "aws4_request");
            String signature = bytesToHex(hmacSha256(kSigning, stringToSign));

            String authHeader = algorithm + " Credential=" + accessKeyId + "/" + credentialScope
                    + ", SignedHeaders=" + signedHeaders + ", Signature=" + signature;

            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(endpoint + "?" + canonicalQuery))
                    .header("host", host)
                    .header("x-amz-date", amzDate)
                    .header("Authorization", authHeader)
                    .header("User-Agent", "ROLETRACE-Security-Research")
                    .timeout(TIMEOUT)
                    .POST(HttpRequest.BodyPublishers.noBody())
                    .build();

            HttpResponse<String> resp = client.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() == 200 && resp.body().contains("GetCallerIdentityResult")) {
                String arn = "Active IAM Principal";
                if (resp.body().contains("<Arn>")) {
                    int a1 = resp.body().indexOf("<Arn>") + 5;
                    int a2 = resp.body().indexOf("</Arn>", a1);
                    if (a2 > a1) arn = resp.body().substring(a1, a2);
                }
                return CanaryResult.success("AWS", "Active AWS IAM credentials verified via STS GetCallerIdentity (" + arn + ")");
            } else if (resp.statusCode() == 403) {
                return CanaryResult.failed("AWS", "Invalid or revoked AWS credentials: returned HTTP 403 Forbidden");
            }
        } catch (Exception e) {
            // Ignore network or timeout errors
        }
        return CanaryResult.skipped("AWS");
    }

    private static byte[] hmacSha256(byte[] key, String data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
    }

    private static String sha256Hex(String data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] hash = md.digest(data.getBytes(StandardCharsets.UTF_8));
        return bytesToHex(hash);
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}
