# Using RoleTrace

## 1. Build

Requires JDK 17 or 21 and internet access to Maven Central (the wrapper downloads Gradle 8.14).

```bash
./gradlew clean test jar
```

Produces `build/libs/ROLETRACE-3.3.0.jar` and executes the JUnit 5 suite.

## 2. Install into Burp Suite

1. Burp Suite Professional / Community → **Extensions** → **Installed** → **Add**.
2. Extension type: **Java**.
3. Select `build/libs/ROLETRACE-3.3.0.jar` (or download from GitHub Releases).
4. Open the **RoleTrace** tab in Burp Suite:
   - **All Findings** & bug-class views (IDOR/BOLA, OTP/2FA, Session, Reset, JWT, CSRF)
   - **File & JS Logic Hunter** (30+ static rules for leaked OTPs, AI/cloud keys, and 2FA bypasses)
   - **Request/Response Split Inspector** (right-click → Send to Repeater / Intruder / Copy cURL)
   - **Attack Chains** (16 multi-step compound ATO graphs)
   - **3-Way Differential IDOR Matrix** (Victim vs. Attacker vs. Unauthenticated with Soft-200 filter)
   - **Flow Graphs** & **Token Registry** (SHA-256 token fingerprints & entropy analysis)
   - **Settings / Telegram Alerts** (disabled by default; configure your own credentials if desired)

If the extension fails to load, check **Extensions → Installed → Errors** and confirm Burp runs on Java 17+.

## 3. Authorized Verification Workflow

Configure your browser to proxy through Burp Suite against an **authorized test target** (for example, your own local staging app or a local instance of OWASP Juice Shop):

1. Authenticate as **Actor A** and **Actor B** in separate browser profiles (or tag requests via Proxy → Match and Replace with `X-RoleTrace-Actor: alice` / `X-RoleTrace-Actor: bob`).
2. Exercise login, OTP verification, password reset, password change, logout, and resource-access endpoints.
3. Inspect findings in **IDOR Matrix**, **Flow Graphs**, **Token Registry**, and **Attack Chains**.
4. Right-click any finding to send it to **Repeater** or copy a Kali-ready `curl` PoC.
5. Export JSON findings and convert to redacted **SARIF 2.1.0 + HTML**:
   ```bash
   python3 scripts/export_sarif.py exported_findings.json -o report_out
   ```

## 4. Manual Checks Worth Pairing with RoleTrace

- **Cross-session password-change invalidation:** verify whether changing the password in Session A invalidates an independent Session B token.
- **OTP rate-limit volume testing:** confirm whether sustained retries eventually trigger lockout/throttling beyond the heuristic window.
