# RoleTrace v3.3.0 — Setup, Build & BApp Store Guide

## 1. Prerequisites
- **Burp Suite Professional or Community Edition**
- **Java 17 or Java 21** (`java -version`)

## 2. Build from Source
```bash
# Linux / macOS
chmod +x gradlew
./gradlew clean test jar

# Windows PowerShell
.\gradlew.bat clean test jar
```
Output artifact: `build/libs/ROLETRACE-3.3.0.jar` (Montoya API `2026.7`, zero bundled runtime dependencies).

## 3. Load into Burp Suite
1. Open Burp Suite → **Extensions** → **Installed** → **Add**.
2. Extension type: **Java**.
3. Select `build/libs/ROLETRACE-3.3.0.jar` (or a tagged GitHub Release JAR).
4. Verify load status in **Extensions → Installed → Output**.

## 4. Privacy & Security Guarantees
- Tokens are stored in memory only as **SHA-256 fingerprints** (`TokenLifecycleTracker`).
- No hardcoded Telegram bot tokens or chat IDs exist anywhere in the codebase (`AlertConfig` is empty/disabled by default).
- Active probes are non-destructive and executed strictly on user-proxied or user-triggered traffic.

## 5. GitHub Release & BApp Store Submission
1. Push to `main` — `.github/workflows/build.yml` compiles and tests across **Java 17** and **Java 21**.
2. Create and push a version tag:
   ```bash
   git tag v3.3.0 && git push origin v3.3.0
   ```
   CI automatically builds `ROLETRACE-3.3.0.jar` and attaches it to the GitHub Release.
3. Submit the repository URL along with `BappManifest.bmf` and `BappDescription.html` at `https://portswigger.net/bappstore`.
