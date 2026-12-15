# OpenELS

> Independent, free, publicly verifiable community container builds of end-of-life (EOL) open-source infrastructure software, built exclusively from publicly available upstream security backports.  
> **Organization**: `https://github.com/open-els` | **Portal**: `https://openels.org`

> **Non-Affiliation Notice**: OpenELS is an independent community project and is **not affiliated with, sponsored by, or endorsed by** Oracle, Canonical, Debian, Red Hat, AlmaLinux, Percona, The PHP Group, or CloudLinux/TuxCare.

---

## Active Production Images

| Stack | Floating Tags | Immutable Tags (Recommended for Prod) | Upstream Security Source | Architectures |
| --- | --- | --- | --- | --- |
| **MySQL 8.0** *(compatible)* | `ghcr.io/open-els/mysql-compat:8.0`<br>`ghcr.io/open-els/mysql-compat:8.0-ubuntu24.04` | `ghcr.io/open-els/mysql-compat:8.0.46-ubuntu24.04.6-r1` | Canonical Ubuntu 24.04 LTS (`noble/main`, Standard Support through `2029-06`) | `linux/amd64`, `linux/arm64` |
| **OpenELS for PHP 8.1** | `ghcr.io/open-els/els-for-php:8.1-cli`<br>`ghcr.io/open-els/els-for-php:8.1-fpm`<br>`ghcr.io/open-els/els-for-php:8.1-apache` | `ghcr.io/open-els/els-for-php:8.1.34-sec20261204-{cli,fpm,apache}-r1` | `remicollet/php-src-security` (`PHP-8.1-security-backports`, native OpenSSL 3) | `linux/amd64`, `linux/arm64` |
| **OpenELS for PHP 8.0** | `ghcr.io/open-els/els-for-php:8.0-cli`<br>`ghcr.io/open-els/els-for-php:8.0-fpm`<br>`ghcr.io/open-els/els-for-php:8.0-apache` | `ghcr.io/open-els/els-for-php:8.0.30-sec20261204-{cli,fpm,apache}-r1` | `remicollet/php-src-security` (`PHP-8.0-security-backports`) + Debian Salsa OpenSSL 3 minimal patches | `linux/amd64`, `linux/arm64` |
| **OpenELS for PHP 7.4** | `ghcr.io/open-els/els-for-php:7.4-cli`<br>`ghcr.io/open-els/els-for-php:7.4-fpm`<br>`ghcr.io/open-els/els-for-php:7.4-apache` | `ghcr.io/open-els/els-for-php:7.4.33-sec20261204-{cli,fpm,apache}-r1` | `remicollet/php-src-security` (`PHP-7.4-security-backports`) + Debian Salsa OpenSSL 3 minimal patches | `linux/amd64`, `linux/arm64` |

*(No cross-major `latest` tags are published to prevent accidental major-version upgrades.)*

### Why `els-for-php` instead of `php` or `php-els`?
Under [PHP License 3.01 Clause 4](https://opensource.org/license/PHP-3.01), derivative builds may not be called `"PHP"` or `"PHP Foo"` without written permission from `group@php.net`, but the clause explicitly permits naming products using the **`"Foo for PHP"`** pattern (*"OpenELS for PHP"* / `ghcr.io/open-els/els-for-php`). See [docs/LEGAL_AND_COMPLIANCE.md](docs/LEGAL_AND_COMPLIANCE.md).

---

## Quick Verification (Mandatory Identity Binding)

Always verify signatures against OpenELS's exact OIDC workflow identity before deploying:

```bash
# 1. Verify Sigstore Cosign keyless signature (bound to release.yml on main)
cosign verify \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity-regexp "^https://github\.com/open-els/openels/\.github/workflows/release\.yml@refs/heads/main$" \
  "ghcr.io/open-els/mysql-compat@sha256:<DIGEST>"

# 2. Verify GitHub SLSA Build Level 2 Provenance & SBOM Attestation
gh attestation verify "oci://ghcr.io/open-els/mysql-compat@sha256:<DIGEST>" \
  --repo "open-els/openels" \
  --signer-workflow "open-els/openels/.github/workflows/release.yml"
```

---

## Documented Compatibility & Known Differences

### MySQL 8.0 (`ghcr.io/open-els/mysql-compat:8.0`)
- **Drop-in tested against `mysql:8.0.46`**: Fixed `UID/GID 999:999`, `/var/run/mysqld` (`1777`), `/etc/mysql/conf.d/` highest override priority, all 8 official environment variables (`MYSQL_ROOT_PASSWORD(_FILE)`, `MYSQL_DATABASE`, `MYSQL_USER`, `MYSQL_PASSWORD(_FILE)`, `MYSQL_ROOT_HOST`, `MYSQL_RANDOM_ROOT_PASSWORD`, `MYSQL_ALLOW_EMPTY_PASSWORD`, `MYSQL_ONETIME_PASSWORD`), all `/docker-entrypoint-initdb.d/` formats (`.sh`, `.sql`, `.sql.gz`, `.sql.bz2`, `.sql.xz`, `.sql.zst`).
- **Safety guards**: Refuses silent irreversible MySQL `<= 5.7` data-dictionary upgrades unless `OPENELS_ALLOW_LEGACY_UPGRADE=1`; refuses blind recursive `chown` on foreign-owned volumes (e.g. Oracle `UID 27`) unless `OPENELS_CHOWN_EXISTING_DATADIR=1`.
- **Known default differences vs official `mysql:8.0.46`** (all `ACTIVE` plugins, `sql_mode`, `utf8mb4`, `caching_sha2_password`, `log_bin` match 100%):
  - `key_buffer_size`: `16M` (Ubuntu default) vs `8M` (official)
  - `max_binlog_size`: `100M` (Ubuntu default) vs `1024M` (official)
  - `myisam_recover_options`: `BACKUP` (Ubuntu default) vs `OFF` (official)
  - Disabled `ndbcluster`/`ndbinfo` plugins are not compiled in Ubuntu's package.

### OpenELS for PHP 7.4 / 8.0 / 8.1 (`ghcr.io/open-els/els-for-php:{7.4,8.0,8.1}-{cli,fpm,apache}`)
- **Drop-in tested against official `php:{7.4,8.0,8.1}-{cli,fpm,apache}`**: Preserves `$PHPIZE_DEPS`, `/usr/local/etc/php`, `/usr/src/php.tar.xz` (patched source), `docker-php-entrypoint`, `docker-php-ext-install`, `docker-php-ext-enable`, `docker-php-ext-configure`, `docker-php-source`, `apache2-foreground` (`mpm_prefork`), and `pecl`.
- **Single OpenSSL 3 ABI**: All binaries, Apache `mod_php` (`libphp*.so`), and compiled extensions link exclusively against Debian 12's maintained OpenSSL 3.0. For 7.4 and 8.0, only Ondřej Surý's minimal Debian Salsa OpenSSL 3 compatibility patches (SHA256-locked in `images/runtime-php/common/patches/MANIFEST.json`) are applied.
- **Two-Layer Transparency**: Trivy scans the Debian 12 OS layer; the source-compiled runtime layer is tracked via custom SPDX SBOM + OpenVEX v0.2.0 published in every GitHub Release.

---

## Repository Layout

- `recipes/` — Declarative YAML lockfiles (single source of truth, Pydantic validated)
- `images/` — Production Dockerfiles, Jinja2 templates, entrypoints, license texts
- `tools/` — Python (`uv`) automation CLI (`openels validate|render|watch|sbom-vex|verify-source`)
- `tests/` — 1:1 `pytest` compatibility, migration, ABI, and security test suite
- `.github/workflows/` — Hardened watch, PR verify, atomic release, and weekly base rebuild workflows
- `docs/` — Architecture, compliance, and Phase 0 empirical evidence
