package com.roletrace.util;

import com.roletrace.core.model.HttpExchange;

import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Enterprise-grade resource identifier and route extractor for modern web applications.
 *
 * <p>Supports:
 * <ul>
 *   <li><b>Modern REST Paths</b>: Sequential integers, 64-bit Snowflake IDs, UUIDs v1-v5, MongoDB ObjectIds (24-hex), and ULIDs.</li>
 *   <li><b>Query Parameters</b>: Resource parameters matching ID patterns (e.g. {@code ?user_id=123}, {@code ?accountId=...}).</li>
 *   <li><b>JSON Request Bodies</b>: Direct and nested JSON fields containing entity identifiers.</li>
 *   <li><b>GraphQL Queries & Mutations</b>: Automatically inspects {@code POST /graphql} payloads, parses the {@code operationName}, operation type, and extracts entity IDs from {@code variables}.</li>
 *   <li><b>Public Catalog Ignorelist</b>: Automatically filters public non-sensitive resources (products, blogs, docs, FAQs).</li>
 * </ul>
 * </p>
 */
public final class ResourceExtractor {

    // Matches path segments: integers (1 to 20 digits, covering 64-bit Snowflake IDs)
    private static final Pattern NUMERIC_ID = Pattern.compile("/([0-9]{1,20})(?:/|$|\\?)");

    // UUIDs v1-v5
    private static final Pattern UUID_ID = Pattern.compile(
            "/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})(?:/|$|\\?)");

    // MongoDB 24-character hexadecimal ObjectId
    private static final Pattern MONGO_ID = Pattern.compile(
            "/([0-9a-fA-F]{24})(?:/|$|\\?)");

    // ULID: 26 characters crockford base32 (uppercase/lowercase alphanumeric, excluding I, L, O, U in canonical form)
    private static final Pattern ULID_ID = Pattern.compile(
            "/([0-9A-HJ-KM-NP-Za-hj-km-np-z]{26})(?:/|$|\\?)");

    // Common entity ID parameter names in query strings and JSON bodies
    private static final Pattern ID_PARAM_KEY = Pattern.compile(
            "(?i)^(id|.*_id|.*Id|uuid|account|user|profile|org|tenant|order|invoice|file|doc|document|customer|ticket|project|item|report|workspace|team)$");

    // Public catalog routes that are intentionally readable by all actors without ownership controls
    private static final Pattern PUBLIC_RESOURCE_ROUTE = Pattern.compile(
        "(?i)/(?:products?|articles?|posts?|blogs?|catalog|categories|news|faq|items?|plans?|tiers?|public|announcements?|features?|pricing|docs?|help|legal|terms|privacy)/"
    );

    // Telemetry, metrics, client-error, beacon, and logging endpoints
    private static final Pattern TELEMETRY_ROUTE = Pattern.compile(
        "(?i)/(?:rum|telemetry|analytics|beacon|collect(?:or)?|track(?:ing)?|metrics|logs?|browser-errors?|client-telemetry|events?|stats?)(?:/|$|\\?)"
    );

    // GraphQL detection
    private static final Pattern GRAPHQL_PATH = Pattern.compile("(?i)/(?:graphql|gql|api/graphql|api/gql|v\\d+/graphql)");
    private static final Pattern GRAPHQL_OP_NAME = Pattern.compile("\"operationName\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern GRAPHQL_OP_TYPE = Pattern.compile("(query|mutation|subscription)\\s+([A-Za-z0-9_]+)");

    // JSON key-value extraction for string or numeric values
    private static final Pattern JSON_KV_STRING = Pattern.compile("\"([A-Za-z0-9_\\-]+)\"\\s*:\\s*\"([^\"]{1,256})\"");
    private static final Pattern JSON_KV_NUMBER = Pattern.compile("\"([A-Za-z0-9_\\-]+)\"\\s*:\\s*([0-9]{1,20})");

    private ResourceExtractor() {}

    public static final class ExtractedResource {
        private final String routeFamily;
        private final List<String> identifiers;
        private final String source; // PATH, QUERY, JSON_BODY, GRAPHQL
        private final String operation; // GET, POST, or GraphQL op

        public ExtractedResource(String routeFamily, List<String> identifiers, String source, String operation) {
            this.routeFamily = routeFamily;
            this.identifiers = identifiers != null ? List.copyOf(identifiers) : List.of();
            this.source = source;
            this.operation = operation;
        }

        public String routeFamily()     { return routeFamily; }
        public List<String> identifiers() { return identifiers; }
        public String source()          { return source; }
        public String operation()       { return operation; }

        @Override
        public String toString() {
            return "[" + source + "] " + operation + " " + routeFamily + " IDs=" + identifiers;
        }
    }

    /**
     * Extracts all identifiable entity resources from an HTTP exchange across path, query,
     * JSON body, and GraphQL operations. Returns an empty list if the route is a public catalog
     * or contains no parameterized entity IDs.
     */
    public static List<ExtractedResource> extract(HttpExchange exchange) {
        if (exchange == null) return List.of();
        String path = exchange.path();
        if (path == null) return List.of();

        // 1. Skip static assets
        String cleanPath = path.split("\\?")[0].toLowerCase();
        if (cleanPath.endsWith(".js") || cleanPath.endsWith(".css") || cleanPath.endsWith(".png")
                || cleanPath.endsWith(".jpg") || cleanPath.endsWith(".gif") || cleanPath.endsWith(".ico")
                || cleanPath.endsWith(".svg") || cleanPath.endsWith(".woff2") || cleanPath.endsWith(".woff")) {
            return List.of();
        }

        // 1b. Skip public non-sensitive informational catalogs
        if (PUBLIC_RESOURCE_ROUTE.matcher(path).find()) {
            return List.of();
        }

        // 1c. Skip telemetry, RUM beacons, metrics, and tracking hosts
        if (TELEMETRY_ROUTE.matcher(path).find()) {
            return List.of();
        }
        String host = exchange.host() != null ? exchange.host().toLowerCase() : "";
        if (host.contains("collector") || host.contains("telemetry") || host.contains("analytics")
                || host.contains("datadog") || host.contains("sentry") || host.contains("merchantpool")
                || host.contains("linkedin.com") || host.contains("twimg.com") || host.contains("githubassets.com")
                || host.contains("googletagmanager.com") || host.contains("doubleclick.net")) {
            return List.of();
        }

        List<ExtractedResource> results = new ArrayList<>();

        // 2. Inspect GraphQL payloads
        if (isGraphQL(exchange)) {
            ExtractedResource gql = extractGraphQL(exchange);
            if (gql != null && !gql.identifiers().isEmpty()) {
                results.add(gql);
                return results; // GraphQL requests are uniquely characterized by operation and variables
            }
        }

        // 3. Inspect REST URL Path segments
        List<String> pathIds = extractPathIds(path);
        if (!pathIds.isEmpty()) {
            String cleanFamily = stripPathIds(path);
            results.add(new ExtractedResource(cleanFamily, pathIds, "PATH", exchange.method()));
        }

        // 4. Inspect Query Parameters
        String query = extractQueryString(exchange.url());
        if (query != null && !query.isBlank()) {
            List<String> queryIds = extractQueryIds(query);
            if (!queryIds.isEmpty()) {
                String route = stripQueryIds(exchange.path());
                results.add(new ExtractedResource(route + " ?{queryParams}", queryIds, "QUERY", exchange.method()));
            }
        }

        // 5. Inspect JSON Request Bodies (for state-changing or parameterized POST/PUT/PATCH)
        String body = exchange.requestBody();
        if (body != null && body.trim().startsWith("{") && !"GET".equalsIgnoreCase(exchange.method())) {
            List<String> bodyIds = extractJsonBodyIds(body);
            if (!bodyIds.isEmpty()) {
                results.add(new ExtractedResource(exchange.path() + " {jsonBody}", bodyIds, "JSON_BODY", exchange.method()));
            }
        }

        return results;
    }

    public static boolean isPublicRoute(String path) {
        return path != null && PUBLIC_RESOURCE_ROUTE.matcher(path).find();
    }

    /** Extracts IDs strictly from a URL path (integers, 64-bit snowflakes, UUIDs, Mongo ObjectIds, ULIDs). */
    public static List<String> extractPathIds(String path) {
        if (path == null || path.isBlank()) return List.of();
        Set<String> ids = new LinkedHashSet<>();

        Matcher mUuid = UUID_ID.matcher(path);
        while (mUuid.find()) ids.add(mUuid.group(1));

        Matcher mMk = MONGO_ID.matcher(path);
        while (mMk.find()) ids.add(mMk.group(1));

        Matcher mUlid = ULID_ID.matcher(path);
        while (mUlid.find()) ids.add(mUlid.group(1));

        Matcher mNum = NUMERIC_ID.matcher(path);
        while (mNum.find()) ids.add(mNum.group(1));

        return new ArrayList<>(ids);
    }

    /** Strips IDs from a URL path, producing a normalized route family. */
    public static String stripPathIds(String path) {
        if (path == null) return "/";
        String r = UUID_ID.matcher(path).replaceAll("/{UUID}/");
        r = MONGO_ID.matcher(r).replaceAll("/{MONGO_ID}/");
        r = ULID_ID.matcher(r).replaceAll("/{ULID}/");
        r = NUMERIC_ID.matcher(r).replaceAll("/{ID}/");
        r = r.replaceAll("/+", "/");
        if (r.endsWith("/") && r.length() > 1) r = r.substring(0, r.length() - 1);
        return r.split("\\?")[0];
    }

    private static boolean isGraphQL(HttpExchange ex) {
        String path = ex.path() != null ? ex.path() : "";
        if (GRAPHQL_PATH.matcher(path).find()) return true;
        String body = ex.requestBody();
        return body != null && (body.contains("\"query\"") || body.contains("\"operationName\""));
    }

    private static ExtractedResource extractGraphQL(HttpExchange ex) {
        String body = ex.requestBody();
        if (body == null || body.isBlank()) return null;

        String opName = "AnonymousOperation";
        Matcher mName = GRAPHQL_OP_NAME.matcher(body);
        if (mName.find()) {
            opName = mName.group(1);
        } else {
            Matcher mType = GRAPHQL_OP_TYPE.matcher(body);
            if (mType.find()) {
                opName = mType.group(2);
            }
        }

        String opType = "query";
        if (body.contains("mutation ") || body.contains("\"mutation\"")) {
            opType = "mutation";
        }

        // Extract IDs from JSON body variables
        List<String> ids = extractJsonBodyIds(body);
        String routeFamily = "graphql:" + opType + ":" + opName;
        return new ExtractedResource(routeFamily, ids, "GRAPHQL", "POST");
    }

    private static List<String> extractQueryIds(String query) {
        List<String> ids = new ArrayList<>();
        for (String pair : query.split("&")) {
            String[] kv = pair.split("=", 2);
            if (kv.length == 2 && ID_PARAM_KEY.matcher(kv[0]).matches()) {
                String val = kv[1].trim();
                if (looksLikeIdentifier(val)) ids.add(val);
            }
        }
        return ids;
    }

    private static List<String> extractJsonBodyIds(String body) {
        List<String> ids = new ArrayList<>();

        Matcher mStr = JSON_KV_STRING.matcher(body);
        while (mStr.find()) {
            String k = mStr.group(1);
            String v = mStr.group(2);
            if (ID_PARAM_KEY.matcher(k).matches() && looksLikeIdentifier(v)) {
                ids.add(v);
            }
        }

        Matcher mNum = JSON_KV_NUMBER.matcher(body);
        while (mNum.find()) {
            String k = mNum.group(1);
            String v = mNum.group(2);
            if (ID_PARAM_KEY.matcher(k).matches()) {
                ids.add(v);
            }
        }

        return ids;
    }

    private static boolean looksLikeIdentifier(String v) {
        if (v == null || v.isBlank()) return false;
        if (v.length() > 64) return false; // Prevent matching long hashes or tokens as IDs
        // Numbers (1-20 digits)
        if (v.chars().allMatch(Character::isDigit)) return true;
        // UUIDs
        if (v.matches("(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")) return true;
        // Mongo ObjectIds
        if (v.matches("(?i)[0-9a-f]{24}")) return true;
        // Prefixed IDs like usr_123, acc_99, org_abc123
        if (v.matches("(?i)[a-z]{2,8}_[0-9a-zA-Z]{3,32}")) return true;
        return false;
    }

    private static String extractQueryString(String url) {
        if (url == null || !url.contains("?")) return null;
        int idx = url.indexOf('?');
        return url.substring(idx + 1);
    }

    private static String stripQueryIds(String path) {
        return path == null ? "/" : path.split("\\?")[0];
    }

    private static final List<String> TENANT_HEADERS = List.of(
        "X-Tenant-Id", "X-Tenant", "X-Org-Id", "X-Organization-Id", "X-Workspace-Id", "Tenant-Id", "Org-Id"
    );
    private static final Pattern TENANT_JSON_PATTERN = Pattern.compile(
        "\"(?:tenant_id|tenantId|org_id|orgId|organization_id|workspace_id|account_id)\"\\s*:\\s*\"?([A-Za-z0-9_\\-]{3,64})\"?",
        Pattern.CASE_INSENSITIVE
    );

    public static String extractTenantId(HttpExchange ex) {
        if (ex == null) return null;
        for (String headerName : TENANT_HEADERS) {
            String val = ex.requestHeader(headerName);
            if (val != null && !val.isBlank()) return val.trim();
        }

        String authHeader = ex.requestHeader("Authorization");
        if (authHeader != null && authHeader.regionMatches(true, 0, "Bearer ", 0, 7)) {
            String rawJwt = authHeader.substring(7).trim();
            String tenantFromJwt = extractTenantFromJwt(rawJwt);
            if (tenantFromJwt != null) return tenantFromJwt;
        }

        String query = extractQueryString(ex.url());
        if (query != null) {
            for (String pair : query.split("&")) {
                String[] kv = pair.split("=", 2);
                if (kv.length == 2) {
                    String k = kv[0].toLowerCase();
                    if (k.equals("tenant_id") || k.equals("org_id") || k.equals("workspace_id") || k.equals("organization_id")) {
                        return kv[1].trim();
                    }
                }
            }
        }

        String reqBody = ex.requestBody();
        if (reqBody != null && reqBody.contains("{")) {
            Matcher m = TENANT_JSON_PATTERN.matcher(reqBody);
            if (m.find()) return m.group(1);
        }

        return null;
    }

    private static String extractTenantFromJwt(String rawJwt) {
        if (rawJwt == null || !rawJwt.contains(".")) return null;
        String[] parts = rawJwt.split("\\.");
        if (parts.length < 2) return null;
        try {
            String padded = parts[1];
            int mod = padded.length() % 4;
            if (mod != 0) padded = padded + "====".substring(mod);
            byte[] bytes = Base64.getUrlDecoder().decode(padded);
            String payload = new String(bytes, StandardCharsets.UTF_8);
            Matcher m = TENANT_JSON_PATTERN.matcher(payload);
            if (m.find()) return m.group(1);
        } catch (Exception ignored) {}
        return null;
    }
}
