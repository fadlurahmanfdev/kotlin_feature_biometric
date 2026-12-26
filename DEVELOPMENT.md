# Development

Notes for the maintainer. For how to use the library, see [README.md](README.md).

## Commands

```bash
./gradlew :mark_authenticator:testDebugUnitTest
./gradlew :mark_authenticator:ktlintCheck            # formatting, check only
./gradlew :mark_authenticator:ktlintFormat           # auto-format, run by hand
./gradlew :mark_authenticator:detekt                 # static analysis
./gradlew :mark_authenticator:dependencyCheckAnalyze # dependency security scan
```

## CI

| Check | When | On a tag, if it fails |
|---|---|---|
| ktlint, detekt (`lint.yml`) | PR to `master`, push to `master`, tag `v*` | Nothing is published |
| Dependency scan (`owasp-dependency-check.yml`) | Mondays 02:00 UTC, tag `v*`, manual | Nothing is published |

The manual publish workflow (`mc-manual.yml`) runs neither check.

## NVD API key

Optional, but the scan is very slow without it. Get one from the
[NVD](https://nvd.nist.gov/developers/request-an-api-key).

- Local: put `NVD_API_KEY=your-key` in `secure.properties` in the project root (not in git), or set the environment
  variable.
- GitHub: add the repository secret `NVD_API_KEY`, and turn on code scanning so the SARIF upload works.

## Dependency scan and suppressions

The scan covers `releaseRuntimeClasspath`, the dependencies consumers of the library inherit. It fails on CVSS 7.0 or
higher and writes HTML and SARIF reports to `mark_authenticator/build/reports/`.

Add accepted risks and false positives to `config/dependency-check/suppressions.xml`; it has templates. Write the reason,
set an `until` date for an accepted risk, and delete a rule that no longer matches (it fails the build). A suppression
hides a finding only here: consumers still inherit it, so note it in the release notes.
