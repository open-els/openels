# OpenELS Legal, Licensing & Trademark Compliance Policy

> Last updated: 2026-12-16  
> Project organization: `https://github.com/open-els` | Portal: `https://openels.org`  
> **Single Source of Truth (SSoT)**: This document is the authoritative governance policy for OpenELS naming, trademarks, licensing, and source-code archival across all phases (superseding the earlier Phase 0 draft L1 naming text in the internal Phase 0/1 baseline document). For the active Phase 2–4 product matrix and upstream lifecycle roadmap, see [`docs/PHASE2_4_MULTI_ELS_PLAN.md`](./PHASE2_4_MULTI_ELS_PLAN.md).

---

## 1. Non-Affiliation Disclaimer

OpenELS is an independent community open-source build project. It is **not affiliated with, sponsored by, or endorsed by** Oracle Corporation, Canonical Ltd., Debian Project, Red Hat Inc., AlmaLinux OS Foundation, PostgreSQL Global Development Group (PGDG), F5 Inc. / NGINX, Redis Ltd., Percona LLC, The PHP Group, or CloudLinux / TuxCare. All third-party product names and trademarks remain the property of their respective owners and are used strictly for descriptive compatibility reference.

---

## 2. PHP License 3.01 Clauses 4 & 6 Naming and Acknowledgment Compliance

Section 4 of the [PHP License 3.01](https://opensource.org/license/PHP-3.01) states:

> *"Products derived from this software may not be called 'PHP', nor may 'PHP' appear in their name, without prior written permission from group@php.net. You may indicate that your software works in conjunction with PHP by saying 'Foo for PHP' instead of calling it 'PHP Foo' or 'phpfoo'."*

Section 6 of the PHP License 3.01 states:

> *"Redistributions of any form whatsoever must retain the following acknowledgment: 'This product includes PHP software, freely available from `<http://www.php.net/software/>`'."*

Because OpenELS builds its EOL runtime from `remicollet/php-src-security` (and, for 7.4/8.0, Debian Salsa OpenSSL 3 compatibility patches), the resulting images follow both Clauses 4 and 6:

1. **Repository & Product Naming**: Unless written permission from `group@php.net` is obtained and archived in this repository (`php_group_written_permission_ref` in `recipes/runtime-php/*.yaml`), OCI image repositories may **never** be named `php`, `php-*`, or `phpfoo` (and `org` may not contain `php`) — they must either follow the explicit `*-for-php` pattern (`ghcr.io/open-els/els-for-php`, product title **`OpenELS for PHP`**) or omit `php` entirely.
2. **Automated Gate G5**: `openels validate` fails CI if any `runtime-php` recipe uses `php`, `php-*`, or `phpfoo` in `image_repo` (or `php` in `org` or tags) without a structured `php_group_written_permission_ref` (`path` under `docs/permissions/`, verified `sha256`, and `granted_at` date) pointing to a non-empty archived permission file in this repository.
3. **Preserved License Texts & Clause 6 Acknowledgment (PHP-Derived Images)**: Every PHP-derived image (`ghcr.io/open-els/els-for-php`) includes verbatim copies of `PHP-LICENSE-3.01`, `ZEND-LICENSE`, `UPSTREAM-NEWS`, `DOCKER-SCRIPTS-LICENSE.MIT`, `SOURCE-OFFER.txt` (carrying the Clause 6 acknowledgment), and (for 7.4/8.0) `PATCH-MANIFEST.json` under `/usr/share/doc/openels/`.

> **Clause 6 Acknowledgment**: This product includes PHP software, freely available from `<http://www.php.net/software/>`.

---

## 3. Oracle MySQL & Upstream Trademark Boundaries

- `MySQL` is a registered trademark of Oracle and/or its affiliates. OpenELS uses the repository name `ghcr.io/open-els/mysql-compat` and descriptive phrases such as *"community container image compatible with MySQL 8.0"* without implying Oracle endorsement or using Oracle/MySQL/Ubuntu logos.
- **Preserved License Texts (MySQL Images)**: Every `mysql-compat` image includes verbatim copies of `LICENSE.GPLv2` and `SOURCE-OFFER.txt` under `/usr/share/doc/openels/`.

---

## 4. Full-Image GPLv2 / LGPL Corresponding Source Compliance

Distributing an OCI container image distributes all binaries inside its rootfs, including GPLv2/LGPL system packages (such as `bash`, `coreutils`, `glibc`, `dpkg`, `mysql-server-8.0`) as well as modified entrypoint scripts.

OpenELS fulfills GPLv2 §2(a) and §3 obligations through three mandatory release artifacts:

1. **Modified Entrypoint Notice (GPLv2 §2(a))**: `images/mysql/8.0/docker-entrypoint.sh` is derived from `docker-library/mysql` (GPL-2.0-only). Its header explicitly preserves upstream copyright, upstream commit SHA, modification date, and a summary of OpenELS modifications.
2. **Primary Source Code Archival**: Each GitHub Release archives the exact Ubuntu source package files (`.dsc`, `.orig.tar.gz`, `.debian.tar.xz`) for `mysql-server-8.0`, exact build scripts, Dockerfiles, and patch files, verified by SHA256.
3. **Full-Image Copyleft Component Manifest & 3-Year Written Offer (GPLv2 §3(b) / LGPL / Copyleft)**:
   - For Debian/Ubuntu-based images, each release generates `gpl-source-manifest.json` from the built image's `dpkg-query` database, listing every installed GPL/LGPL Debian/Ubuntu source package, exact version, and the locked `snapshot.ubuntu.com` / `snapshot.debian.org` timestamp from which its verbatim source archive can be retrieved.
   - For AlmaLinux RPM-based images (`almalinux_rpm`), each release inspects `rpm -qa`, evaluates every `%{LICENSE}` via structured SPDX/Fedora AST parsing, and immutably archives 100% of mandatory Copyleft (`GPL`/`LGPL`/`AGPL`/`MPL`/`GFDL`) SRPMs per §5.1 below (with deduplicated base-layer SRPM releases + per-stack incremental SRPM bundles).
   - Every image embeds `/usr/share/doc/openels/SOURCE-OFFER.txt` containing the written offer valid for **at least 3 years** from the image release date, plus license copies for all distributed OpenELS Apache-2.0 guard/helper scripts (`/usr/share/doc/openels/LICENSE-APACHE-2.0` where Apache-2.0 scripts are shipped) and upstream entrypoint/runtime notices. The verbatim canonical written offer texts embedded into production images are maintained as single sources of truth at:
     - MySQL Compat images: [`images/mysql/8.0/SOURCE-OFFER.txt`](../images/mysql/8.0/SOURCE-OFFER.txt)
     - OpenELS for PHP images: [`images/runtime-php/common/SOURCE-OFFER.txt`](../images/runtime-php/common/SOURCE-OFFER.txt)
     - Nginx Compat images: [`images/nginx/1.24/SOURCE-OFFER.txt`](../images/nginx/1.24/SOURCE-OFFER.txt)
     - Redis Compat images: [`images/redis/7.0/SOURCE-OFFER.txt`](../images/redis/7.0/SOURCE-OFFER.txt)
     - PostgreSQL Compat images: [`images/postgres/13/SOURCE-OFFER.txt`](../images/postgres/13/SOURCE-OFFER.txt)

---

## 5. Phase 2–4 Multi-Stack Licensing, RPM Copyleft SRPM Archival & PQC Policy

All new stacks introduced under [`docs/PHASE2_4_MULTI_ELS_PLAN.md`](./PHASE2_4_MULTI_ELS_PLAN.md) inherit the non-affiliation disclaimer, 3-year written source offer, and automated Gate G5 validation:

| Planned Stack | Primary License | Entrypoint Upstream & License | Required Image Repo & Trademark Boundary |
| --- | --- | --- | --- |
| **OpenELS for PHP 8.2** | `PHP-3.01` + `Zend` | `docker-library/php` (`MIT`) + `openels-guard.sh` (`Apache-2.0`) | `ghcr.io/open-els/els-for-php` (PHP-3.01 Clauses 4 & 6; identical to 7.4/8.0/8.1) |
| **Nginx 1.24** | `BSD-2-Clause` | `nginxinc/docker-nginx` (`BSD-2-Clause`) + `openels-guard.sh` | `ghcr.io/open-els/nginx-compat` (no F5/NGINX endorsement or logo) |
| **Redis 7.0 / 6.2** | `BSD-3-Clause` | `docker-library/redis` (`BSD-3-Clause`) + `openels-guard.sh` | `ghcr.io/open-els/redis-compat` (pre-SSPL/RSALv2/AGPLv3 BSD-3 series only; no Redis Ltd. endorsement) |
| **PostgreSQL 13 / 12** | `PostgreSQL` | `docker-library/postgres` (`MIT`) + `openels-guard.sh` | `ghcr.io/open-els/postgres-compat` (no PGDG endorsement or logo) |
| **Python 3.9** | `PSF-2.0` | `docker-library/python` (`MIT`) + `openels-guard.sh` | `ghcr.io/open-els/python-compat` (no PSF endorsement or logo) |
| **MySQL 5.7** *(Percona public source)* | `GPL-2.0-only` | `docker-library/mysql` (`GPL-2.0-only`, GPLv2 §2(a) modified header) + `openels-guard.sh` | `ghcr.io/open-els/mysql-compat:5.7` (no Oracle/Percona endorsement or logo; full source + Boost 1.59 archive) |

### 5.1 Full-Image RPM Copyleft SRPM Archival Obligation (`almalinux_rpm`)
- Even when an application binary carries a permissive license (`MIT`, `BSD`, `PSF-2.0`, `PostgreSQL`), the container rootfs distributes Copyleft (`GPL`/`LGPL`/`AGPL`/`MPL`/`GFDL`) OS packages from AlmaLinux/Debian/Ubuntu.
- Because AlmaLinux `repo.almalinux.org` supersedes intermediate errata NVRAs and `vault.almalinux.org` only freezes final minor snapshots, **every `almalinux_rpm` release must immutably archive 100% of installed Copyleft packages' exact `.src.rpm` files** (deduplicated by `base_image_digest`) with verified SHA-256 checksums, rather than relying on mutable upstream repository URLs.
- Copyleft detection must parse RPM `%{LICENSE}` via a structured SPDX/Fedora license expression parser (never naive substring matching), and Gate G5 must assert that every Copyleft package listed in `gpl-source-manifest.json` maps to an archived SRPM SHA-256.

### 5.2 Wave 3B `openssl-compat` Free-Source, Single-ABI & Non-PQC Disclosure Rule
- If standalone transition images for OpenSSL 1.1.1 / 3.0 are built in Wave 3B, they may consume **only free public upstreams** (AlmaLinux 8 `baseos` `openssl-1.1.1k` SRPM through `2029-05-31`; Ubuntu 24.04 `noble/main` `openssl 3.0.13` through `2029-06`) — commercial paywalled feeds (including Freexian ELTS) are strictly prohibited.
- `openssl-compat` is **forbidden as a shared base layer for other OpenELS stacks**; any prefixed `/opt/openels/openssl/<ver>` image must pass `ldd`/`readelf` Single-ABI verification and carry a prominent warning stating that OpenSSL 1.1.1 / 3.0 do **not** implement NIST PQC (`ML-KEM` / `ML-DSA`) and must not terminate long-confidentiality public TLS traffic (public edge termination must upgrade to OpenSSL 3.5 LTS or equivalent PQC-capable TLS stacks).
