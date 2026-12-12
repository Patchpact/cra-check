# Patchpact CRA check

A GitHub Action that checks every release against what the EU **Cyber Resilience Act** (Regulation 2024/2847) asks of software makers:

- **SBOM**: writes a CycloneDX 1.6 SBOM of your shipped dependencies (Annex I Part II(1)).
- **Known vulnerabilities**: checks every component against [OSV.dev](https://osv.dev).
- **Actively exploited vulnerabilities**: flags components listed as exploited by ENISA's EU Vulnerability Database or the CISA Known Exploited Vulnerabilities catalogue, because the CRA requires a 24-hour early warning when an exploited vulnerability affects your product (Art. 14, in force since 11 September 2026).
- **Vulnerability contact and disclosure policy**: looks for `SECURITY.md` and `security.txt`, and writes templates when they are missing (Annex I Part II(5)-(6)).
- **Support period**: checks that you declared one (Art. 13(8)).
- **Cryptography inventory (CBOM)**: finds the algorithms your source code uses (RSA, elliptic curves, Diffie-Hellman, MD5, SHA-1, DES, and post-quantum ML-KEM, ML-DSA, SLH-DSA) and the crypto libraries you depend on, with file and line, and adds them to the SBOM as CycloneDX cryptographic assets. It is the first step of the EU post-quantum roadmap: start by the end of 2026, high-risk uses done by 2030.

It writes a readiness score and a report to the job summary, keeps one up-to-date comment on each pull request, and writes a readiness badge for your README. No account. The only data that leaves your runner is package names and versions sent to OSV.dev; the exploited lists are downloaded, not queried with your data. Zero dependencies: the Action does not download or execute third-party code.

## Usage

```yaml
name: CRA check
on:
  push:
    tags: ['v*']
  pull_request:
permissions:
  contents: read
  pull-requests: write   # only for the PR comment
jobs:
  cra:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: patchpact/cra-check@v0
        with:
          security-contact: security@yourcompany.com
          support-period-end: '2031-12-31'
      - uses: actions/upload-artifact@v4
        with:
          name: sbom
          path: patchpact-sbom.cdx.json
```

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Directory to scan |
| `sbom-file` | `patchpact-sbom.cdx.json` | Where to write the SBOM |
| `include-dev` | `false` | Include development dependencies |
| `fail-on` | `exploited` | Fail on `exploited`, `critical`, `high`, `any` or `none` |
| `security-contact` | | Email or URL for vulnerability reports, used in templates |
| `support-period-end` | | End of your support period, `YYYY-MM-DD` |
| `write-templates` | `true` | Write `SECURITY.md` and `security.txt` templates to `patchpact-templates/` when missing |
| `comment-on-pr` | `true` | Keep one report comment on the pull request, updated on every run |
| `github-token` | `${{ github.token }}` | Token for the PR comment |
| `crypto-scan` | `true` | Scan source code for cryptographic algorithms and add them to the SBOM as a CBOM. Nothing leaves the runner |
| `badge-file` | `patchpact-badge.svg` | Where to write the readiness badge; empty to disable |
| `patchpact-token` | | Upload key from the Patchpact dashboard, as a secret. When set, the SBOM from the default branch and from tags is sent for daily monitoring, alerts and the reporting clock. Pull requests are never uploaded |
| `patchpact-url` | `https://patchpact.com` | Dashboard address |
| `euvd-url` | ENISA search API | ENISA EU Vulnerability Database; empty to disable |

Outputs: `sbom-path`, `components`, `vulnerabilities`, `exploited`, `readiness`, `quantum-vulnerable`, `weak-crypto`.

## Daily monitoring (optional, paid)

The check above runs only when the workflow runs. With a dashboard upload key, Patchpact re-checks the last SBOM every day, emails you when a component becomes actively exploited, and runs the Art. 14 reporting clock with drafts:

```yaml
      - uses: patchpact/cra-check@v0
        with:
          patchpact-token: ${{ secrets.PATCHPACT_TOKEN }}
```

Only the SBOM (component names, versions, package URLs) and whether SECURITY.md and security.txt exist are sent. An upload failure is a warning; it never fails your build.

## Supported ecosystems

| Ecosystem | Files |
|---|---|
| JavaScript | `package-lock.json` (v2/v3), `yarn.lock` (v1 and Berry), `pnpm-lock.yaml` (v6 to v9) |
| PHP / WordPress | `composer.lock` |
| Java / Kotlin | `gradle.lockfile`, `pom.xml` (declared dependencies only; for transitive ones, generate a lockfile or a CycloneDX SBOM with your build tool) |
| Rust | `Cargo.lock` |
| Go | `go.mod` |
| Python | pinned `requirements*.txt`, `poetry.lock` |
| Dart / Flutter | `pubspec.lock` |
| Ruby | `Gemfile.lock` |

Not yet: NuGet, Swift Package Manager, CocoaPods.

Pull requests from forks get a read-only token, so they cannot be commented on; the report stays in the job summary.

## What it does not do

It does not certify conformity, submit reports to authorities, or replace your own assessment of whether a vulnerability affects your product. It shows what the regulation asks for and what it could verify. Not legal advice.

## Development

    npm test

## Licence

MIT
