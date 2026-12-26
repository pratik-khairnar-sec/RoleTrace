package com.roletrace.enterprise;

import java.util.*;

/**
 * Module 8: Developer-ready remediation snippets by stack (Spring Security, Node/Express,
 * Python FastAPI, Nginx API Gateway) keyed by CWE/invariant class.
 */
public final class RemediationPlaybook {

    public enum Stack { SPRING_JAVA, NODE_EXPRESS, PYTHON_FASTAPI, NGINX_GATEWAY }

    private RemediationPlaybook() {}

    public static String snippet(String cweOrTitle, Stack stack) {
        String key = cweOrTitle == null ? "" : cweOrTitle.toUpperCase(Locale.ROOT);
        if (key.contains("639") || key.contains("IDOR") || key.contains("BOLA") || key.contains("TENANT")) {
            return switch (stack) {
                case SPRING_JAVA -> "@PreAuthorize(\"@authz.ownsAccount(authentication, #accountId)\")\n@GetMapping(\"/api/accounts/{accountId}\")\npublic Account get(@PathVariable String accountId) { ... }";
                case NODE_EXPRESS -> "const acc = await db.accounts.findOne({ _id: req.params.id, tenantId: req.user.tenantId, ownerId: req.user.id });\nif (!acc) return res.status(404).json({ error: 'Not found' });";
                case PYTHON_FASTAPI -> "row = await db.fetch_one('SELECT * FROM accounts WHERE id=$1 AND tenant_id=$2 AND owner_id=$3', id, user.tenant_id, user.id)\nif not row: raise HTTPException(status_code=404)";
                case NGINX_GATEWAY -> "# Enforce tenant/subject binding at the backend; never trust client X-Tenant-Id headers:\nproxy_set_header X-Tenant-Id \"\";\nproxy_set_header X-Original-URL \"\";";
            };
        }
        if (key.contains("347") || key.contains("JWT")) {
            return switch (stack) {
                case SPRING_JAVA -> "Jwts.parser().verifyWith(publicKey).requireIssuer(\"https://auth.example\").build().parseSignedClaims(token);";
                case NODE_EXPRESS -> "jwt.verify(token, PUBLIC_KEY, { algorithms: ['RS256'], issuer: 'https://auth.example' });";
                case PYTHON_FASTAPI -> "jwt.decode(token, PUBLIC_KEY, algorithms=['RS256'], issuer='https://auth.example')";
                case NGINX_GATEWAY -> "# Terminate and validate JWT issuer/alg at gateway before upstream forwarding;\n# reject tokens missing 'exp' or containing 'alg: none'.";
            };
        }
        if (key.contains("942") || key.contains("CORS")) {
            return switch (stack) {
                case SPRING_JAVA -> "config.setAllowedOrigins(List.of(\"https://app.example.com\"));\nconfig.setAllowCredentials(true);";
                case NODE_EXPRESS -> "const ALLOW = new Set(['https://app.example.com']);\napp.use(cors({ origin: (o, cb) => cb(null, ALLOW.has(o)), credentials: true }));";
                case PYTHON_FASTAPI -> "app.add_middleware(CORSMiddleware, allow_origins=['https://app.example.com'], allow_credentials=True)";
                case NGINX_GATEWAY -> "if ($http_origin = \"https://app.example.com\") {\n  add_header Access-Control-Allow-Origin $http_origin always;\n  add_header Access-Control-Allow-Credentials true always;\n}";
            };
        }
        if (key.contains("294") || key.contains("307") || key.contains("OTP") || key.contains("640") || key.contains("RESET")) {
            return switch (stack) {
                case SPRING_JAVA -> "// Consume single-use token atomically via Redis GETDEL and enforce 5-attempt lockout.\nString stored = redis.opsForValue().getAndDelete(\"otp:\" + userId);";
                case NODE_EXPRESS -> "const stored = await redis.getDel(`otp:${userId}`);\nif (!stored || !crypto.timingSafeEqual(Buffer.from(stored), Buffer.from(code))) return res.sendStatus(401);";
                case PYTHON_FASTAPI -> "stored = await redis.getdel(f'otp:{user_id}')\nif not stored or not hmac.compare_digest(stored, code): raise HTTPException(401)";
                case NGINX_GATEWAY -> "limit_req_zone $binary_remote_addr zone=auth:10m rate=5r/m;\nlocation /api/otp/ { limit_req zone=auth burst=3 nodelay; }";
            };
        }
        return switch (stack) {
            case SPRING_JAVA -> "// Enforce server-side RBAC, rotate session IDs on privilege change, and log security events.";
            case NODE_EXPRESS -> "// Deny-by-default auth middleware; regenerate req.session on login and destroy on logout/password change.";
            case PYTHON_FASTAPI -> "# Require verified server-side session/principal dependency on every state-changing route.";
            case NGINX_GATEWAY -> "add_header Strict-Transport-Security \"max-age=63072000; includeSubDomains\" always;\nadd_header X-Content-Type-Options \"nosniff\" always;";
        };
    }

    public static Map<Stack, String> allStacks(String cweOrTitle) {
        Map<Stack, String> map = new EnumMap<>(Stack.class);
        for (Stack s : Stack.values()) map.put(s, snippet(cweOrTitle, s));
        return map;
    }
}
