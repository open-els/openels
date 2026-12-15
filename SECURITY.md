# OpenELS Security Policy

## Scope and Transparency Model

OpenELS provides independent, publicly verifiable community container builds of end-of-life (EOL) open-source infrastructure software, built exclusively from publicly available upstream security backports.

**Explicit Non-Guarantees:**
- OpenELS is **not** a commercial extended support vendor and does **not** offer zero-day or commercial SLA patching guarantees.
- Upstream security patches come strictly from audited public sources (e.g. Canonical Ubuntu 24.04 LTS `main` repository for MySQL 8.0; `remicollet/php-src-security` for EOL PHP security backports). Canonical or community maintenance is **not** Oracle or PHP Group official support.

## Two-Layer Vulnerability Verification

1. **OS Package Layer (Trivy)**: Every image is scanned on both native `amd64` and `arm64` runners by a SHA256-verified pinned version of Trivy against distro OVAL/USN/DSA feeds. Builds fail on any fixable `CRITICAL` or `HIGH` OS vulnerability (`--ignore-unfixed --severity CRITICAL,HIGH --exit-code 1`). Negative-control scans against unpatched historical snapshots are run periodically to verify scanner detection effectiveness.
2. **Source-Compiled Runtime Layer (Custom SPDX SBOM + OpenVEX)**: Because source-compiled binaries in `/usr/local` (such as the OpenELS for PHP 8.1/7.4/8.0 runtime) are invisible to OS-package-only scanners, OpenELS publishes a custom SPDX 2.3 JSON SBOM (`purl`, `source_commit`, `patch_level`) paired with an OpenVEX v0.2.0 statement anchored strictly to the built recipe version/commit (`openels watch --pinned`) and cross-checked against upstream security advisories (`ubuntu.com/security/cves` or `php/php-src` GHSA). Unverified changelog/NEWS mentions remain `under_investigation` to prevent false-negative suppression.
3. **OpenSSL 3 Stream EOF Disclosure (`7.4` / `8.0` / `8.1`)**: Both the Debian Salsa bug-79589 patch (applied to 7.4 and 8.0) and upstream PHP 8.1.7+ set `SSL_OP_IGNORE_UNEXPECTED_EOF` on OpenSSL 3 streams to preserve legacy TLS peer interoperability; as a result, unexpected TLS EOF without `close_notify` does not raise a fatal stream truncation error.
4. **Provenance & Signing Scope**: Every published multi-arch digest is signed with Sigstore Cosign keyless OIDC and attested via GitHub `actions/attest-build-provenance` + `actions/attest-sbom` strictly from `release.yml@refs/heads/main` after manual `production` approval (binding the assembled multi-arch digest to the exact git commit SHA and approved workflow run).

## Reporting a Vulnerability

- **Upstream kernel/runtime CVEs**: Report directly to the respective upstream security team (Ubuntu Security Team, PHP Security Group, or `remicollet/php-src-security`).
- **OpenELS packaging, entrypoint, CI/CD, or supply-chain issues**: Please open a private GitHub Security Advisory at `https://github.com/open-els/openels/security/advisories/new` rather than a public issue.
