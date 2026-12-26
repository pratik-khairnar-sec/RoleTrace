# Contributing

1. Fork and create a branch.
2. Build and test: `./gradlew clean test jar` (JDK 17 or 21).
3. New invariants: implement `Invariant` (or `GlobalInvariant`), register it in
   `InvariantEngine.registerDefaults()`, add a JUnit test, and document it in `docs/INVARIANTS.md`.
4. Never include real credentials, tokens, or traffic captures from real targets in code, tests, or docs.
5. Open a pull request describing the behavior change.
