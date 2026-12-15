# OpenELS Security Policy

## Scope and Transparency Model

OpenELS provides independent, publicly verifiable community container builds of end-of-life (EOL) open-source infrastructure software, built exclusively from publicly available upstream security backports.

**Explicit Non-Guarantees:**
- OpenELS is **not** a commercial extended support vendor and does **not** offer zero-day or commercial SLA patching guarantees.
- Upstream security patches come strictly from audited public sources (e.g. Canonical Ubuntu 24.04 LTS `main` repository for MySQL 8.0; `remicollet/php-src-security` for EOL PHP security backports). Canonical or community maintenance is **not** Oracle or PHP Group official support.

## Two-Layer Vulnerability Verification

1. **OS Package Layer (Trivy)**: Every image is scanned by a pinned version of Trivy against distro OVAL/USN/DSA feeds. Builds fail on any fixable `CRITICAL` or `HIGH` OS vulnerability. Negative-control scans against unpatched historical snapshots are run periodically to verify scanner detection effectiveness.
2. **Source-Compiled Runtime Layer (Custom SBOM + OpenVEX)**: Because source-compiled binaries in `/usr/local` (such as the PHP 8.1/7.4/8.0 runtime) are invisible to OS-package-only scanners, OpenELS publishes a custom SPDX/CycloneDX SBOM (`purl`, `source_commit`, `patch_level`) paired with an OpenVEX v0.2.0 statement cross-checked against upstream security advisories (`php/php-src` GHSA). Any unpatched or non-backported CVE is explicitly disclosed.

## Reporting a Vulnerability

- **Upstream kernel/runtime CVEs**: Report directly to the respective upstream security team (Ubuntu Security Team, PHP Security Group, or `remicollet/php-src-security`).
- **OpenELS packaging, entrypoint, CI/CD, or supply-chain issues**: Please open a private GitHub Security Advisory at `https://github.com/open-els/openels/security/advisories/new` rather than a public issue.
