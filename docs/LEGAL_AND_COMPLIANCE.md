# OpenELS Legal, Licensing & Trademark Compliance Policy

> Last updated: 2026-12-15  
> Project organization: `https://github.com/open-els` | Portal: `https://openels.org`

---

## 1. Non-Affiliation Disclaimer

OpenELS is an independent community open-source build project. It is **not affiliated with, sponsored by, or endorsed by** Oracle Corporation, Canonical Ltd., Debian Project, Red Hat Inc., AlmaLinux OS Foundation, Percona LLC, The PHP Group, or CloudLinux / TuxCare. All third-party product names and trademarks remain the property of their respective owners and are used strictly for descriptive compatibility reference.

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
3. **Full-Image GPL/LGPL Component Manifest & 3-Year Written Offer (GPLv2 §3(b))**:
   - Each release generates `gpl-source-manifest.json` from the built image's `dpkg-query` database, listing every installed GPL/LGPL Debian/Ubuntu source package, exact version, and the locked `snapshot.ubuntu.com` / `snapshot.debian.org` timestamp from which its verbatim source archive can be retrieved.
   - Every image embeds `/usr/share/doc/openels/SOURCE-OFFER.txt` containing the written offer valid for **at least 3 years** from the image release date. The verbatim canonical written offer texts embedded into production images are maintained as single sources of truth at:
     - MySQL Compat images: [`images/mysql/8.0/SOURCE-OFFER.txt`](../images/mysql/8.0/SOURCE-OFFER.txt)
     - OpenELS for PHP images: [`images/runtime-php/common/SOURCE-OFFER.txt`](../images/runtime-php/common/SOURCE-OFFER.txt)
