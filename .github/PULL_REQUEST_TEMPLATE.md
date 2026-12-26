## Summary
<!-- Briefly describe what changed and why. -->

## Verification Checklist
- [ ] `./gradlew clean test jar` passes on Java 17/21 (or confirmed via CI)
- [ ] `python3 scripts/verify_roletrace_static.py` exits `0`
- [ ] `python3 -m unittest -v tests/test_suite_integrity.py tests/test_wave2_features.py` passes
- [ ] No real tokens, cookies, target traffic, labs, or Docker files added
