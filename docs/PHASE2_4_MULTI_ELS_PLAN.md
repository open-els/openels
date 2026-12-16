# OpenELS Phase 2–4 多产品线 ELS 扩展架构与实施计划

> **文档状态**：v2.0 终稿（已经过 `pi-review --web` 独立审查并完成全部 1 项 P0、4 项 P1、8 项 P2 核验修订）  
> **基准核查日期**：2026-12-16  
> **独立审查记录**：Pi Review（`opencode-go/deepseek-v4.1-flash`, `--thinking high`, `--web`, `STATUS=complete`, 12 turns / 34 tools，2026-12-16 完成独立复审并闭环全部 P0/P1/P2）  
> **适用项目**：OpenELS（`https://github.com/open-els/openels` | `https://openels.org`）  
> **单一真相源声明**：自本文档 v2.0 定稿起，**产品扩展矩阵与上游生命周期**以本文档为准，**法务、许可证与命名红线**以 [docs/LEGAL_AND_COMPLIANCE.md](./LEGAL_AND_COMPLIANCE.md) 为唯一真相源；早期内部 Phase 0/1 历史基线文档（`OPENELS_ARCHITECTURE_AND_PHASE0_1_PLAN.md`）中已过时的 Phase 2–4 草案、旧 L1 命名与 Freexian 条目已在 `P2-0` 中标注为 `superseded`。  
> **产品边界约束**：Phase 2–4 继续坚持**容器优先**（GHCR 双架构 `linux/amd64` + `linux/arm64` + 透明供应链 + 静态安全 API），宿主机 APT/RPM 源仍按需后置。

---

## 一、战略背景与 2026-12-16 实证筛选结论

OpenELS Phase 1 已在 **MySQL 8.0（Canonical Ubuntu 24.04 `noble/main`）** 与 **OpenELS for PHP 7.4 / 8.0 / 8.1（`remicollet/php-src-security` + Debian 12 单一 OpenSSL 3.0 ABI）** 上跑通声明式配方、快照锁定、双架构原生构建、Cosign 无密钥签名、SLSA Build L2 Provenance、SPDX 2.3 SBOM、配方锁定 OpenVEX 与 3 年源码归档闭环。

Phase 2–4 将这套供应链体系**受控复制**到更多高价值 EOL 基础软件，并严守三条红线：
1. **绝不引入伪上游或短命上游**：免费公开维护跑道低于 **12 个月**、位于无安全保障仓库（如 Ubuntu `universe`）、或安全维护范围黑盒化的候选直接排除。
2. **明确区分“安全补丁跑道等级”**：严格区分 **企业级长期维护流**（RHEL/AlmaLinux Full-Life、Ubuntu LTS `main`）、**社区尽力而为 LTS**（Debian 12 LTS `best-effort` ~230 包）与 **滞后公开源码**（Percona 5.7 季度公开），绝不混为一谈。
3. **明确区分“经典漏洞续命”与“后量子密码（PQC）合规”**：不在 PQC 时代误导企业将旧版加密组件直接暴露于公网高敏流量。

### 1.1 明确排除与暂缓清单（2026-12-16 一手 API 实证）

| 排除/暂缓软件 | 实证依据（2026-12-16 实时核查） | 处理结论 |
| --- | --- | --- |
| **MariaDB 10.5** | 虽有 AlmaLinux 9 Full-Life 支持至 `2032-05-31`，但经产品战略决策不纳入本期范围 | **按决策剔除** |
| **MariaDB 10.6**（EOL `2026-07`） | Ubuntu Launchpad API 实测 `jammy/mariadb-10.6` 位于 **`universe`**（无免费安全保障），AlmaLinux 无 10.6 流 | **实证排除** |
| **PostgreSQL 14**（EOL `2026-11`） | 仅 Ubuntu 22.04 `jammy/main`（`14.25-0ubuntu0.22.04.2`）提供免费维护，但 Standard Support 于 **`2027-06` 结束（仅剩 6 个月）**，低于 12 个月最低跑道门禁 | **实证排除** |
| **Python 3.10**（EOL `2026-10`） | 同上，仅 Ubuntu 22.04 `jammy/main` 覆盖，**仅剩 6 个月** | **实证排除** |
| **Node.js 18 / 20**（EOL `2025-04` / `2026-04`） | Ubuntu `noble`/`resolute` 的 `nodejs` 全系在 **`universe`**；AlmaLinux 8/9 已退役 18/20（2026 仅活跃 22/24/26）；Debian 对 V8/Node.js 安全支持长期受限 | **实证排除**（避免 V8 漏洞黑盒） |
| **Percona XtraBackup 2.4 / PXC 5.7 & 8.0** | `percona/percona-xtrabackup@2.4` 最后提交停在 `2025-06-02`；PXC 公开标签停滞且严重滞后商业版 | **实证排除** |
| **OpenJDK 8 / 11 / 17、MongoDB 4.4–6.0、Tomcat 8.5/10** | OpenJDK 已有 Temurin / Corretto 免费维护版；MongoDB 为 SSPL 且无公开 ELS 上游；Ubuntu `tomcat10` 位于 `universe` | **实证排除** |

---

## 二、PQC 后量子安全时代专题：OpenSSL 1.1.1 / 3.0 与 OpenSSL 3.5 的战略边界

### 2.1 经联网核验的行业硬现实（截至 2026 年 12 月）

1. **OpenSSL 3.5 LTS 是后量子密码（PQC）时代的分水岭**：
   - **OpenSSL 3.5 LTS**（维护至 **`2030-04-08`**）原生内置 NIST 三大后量子算法标准：**ML-KEM（FIPS 203）**、**ML-DSA（FIPS 204）**、**SLH-DSA（FIPS 205）**，并在 TLS 1.3 默认支持的密钥交换组中优先加入混合后量子组 **`X25519MLKEM768`**。
   - **重要合规精度说明（绝不过度宣传）**：
     - **NIST IR 8547**（`2026-10-27` 正式定稿）要求在 **2030 年后弃用、2035 年后禁用所有量子易受攻击的公钥算法与全部密钥长度**（涵盖 RSA、ECDSA、EdDSA、DSA、DH、ECDH）。
     - **NSA CNSA 2.0** 要求软件/固件签名及网络设备于 **2030 年**、浏览器/云服务于 **2033 年** 独家切换至更高安全参数（**ML-KEM-1024** 与 **ML-DSA-87**，并满足相应 FIPS 认证）。
     - 因此，OpenSSL 3.5 默认协商的 **`X25519MLKEM768`（基于 ML-KEM-768）可在通信双方均支持时有效缓解公网“先窃取、后解密（HNDL）”密钥交换风险，但其本身不构成 CNSA 2.0 合规**；同时证书与签名在全网 PKI 切换前仍多为经典算法，且 FIPS 模式下对混合 KEM / PQC provider 的支持仍需按发行版 FIPS 认证范围实测确认。
2. **OpenSSL 1.1.1 / 3.0 不会获得发行版原生 PQC 回移植**：
   - OpenSSL 1.1.1 已于 `2023-09-11` EOL，OpenSSL 3.0 已于 `2026-09-07` EOL。
   - Ubuntu 24.04 `noble/main`（`3.0.13-0ubuntu3.18`，免费至 `2029-06`）、Debian 12 LTS（`3.0.20-1~deb12u2`，best-effort 至 `2028-06`）与 AlmaLinux 8 BaseOS（`1.1.1k-19.el8_10`，免费至 `2029-05-31`）**只回移植经典安全 CVE 修复，不回移植 ML-KEM / ML-DSA**。
   - **发行版上游动向核验**：RHEL 9 / AlmaLinux 9 已从 **EL9.7（`2025-11`，OpenSSL `3.5.1`）起提前将基础 OpenSSL 从 3.0 rebase 至 3.5 系列**（当前 EL9.9 经 `ALSA-2026:111466` 于 `2026-12-10` 更新至 `openssl-3.5.10-1.el9_9`）；Debian 13 (`trixie`, `3.5.7`) 与 Ubuntu 26.04 (`resolute`, `3.5.5`) 也已全面进入 OpenSSL 3.5 系列。

### 2.2 企业真实落地策略：外紧内缓的分层架构

- **公网边界层（必须升级 OpenSSL 3.5+，不能只保兼容）**：公网 CDN、WAF、API 网关、反向代理、VPN 与跨公网专线入口必须优先切换至支持混合后量子密钥交换的 TLS 终结层（OpenSSL 3.5+ / BoringSSL），立即阻断公网 HNDL 风险；受 CNSA 2.0 等高合规约束的政企还需按需配置 `ML-KEM-1024` / `ML-DSA-87` 与 FIPS 校验。
- **内网隔离过渡层（短期兼容性续命）**：位于边界网关后方、处于私有隔离网络内的遗留闭源二进制、旧版数据库客户端驱动或无法立即重编的内部应用，在 1–3 年退场窗口内需要无已知高危经典 CVE 的兼容运行环境。

### 2.3 对 OpenELS 架构与选品的 3 项硬决策

1. **Wave 2B（AlmaLinux 9 底座）天然获得 OpenSSL 3.5 系列能力**：`PostgreSQL 13`、`Redis 6.2`、`Python 3.9` 基于 EL9.7+（当前 `9.9`）构建，其系统 OpenSSL 自动为 **`3.5.x` 系列**（支持混合后量子密钥交换 `X25519MLKEM768`，取决于对端协商；不宣称 CNSA 2.0 合规）。CI 门禁校验 OpenSSL 主次版本为 `3.5.x`，不硬编码补丁号 `.10`。
2. **Nginx 1.24 显式加注公网 PQC 边界声明**：基于 Ubuntu 24.04（OpenSSL 3.0）构建的 `nginx-compat:1.24` 面向存量模块与配置兼容；文档显式要求——若直接面向公网承担长保密期 TLS 终结，应前置 PQC 边界网关，或在 Wave 3 选择基于 Debian 13 / AlmaLinux 10（OpenSSL 3.5）的 `nginx-compat:1.26`。
3. **OpenSSL 1.1.1 / 3.0 降级为 Wave 3B 严格受限独立镜像（严禁作公共基础层）**：
   - **唯一允许的免费公开补丁源**（严格排除 Freexian 商业 ELTS）：
     - `OpenSSL 1.1.1`：**AlmaLinux 8 `baseos`（`openssl-1.1.1k` SRPM，免费公开至 `2029-05-31`）**；
     - `OpenSSL 3.0`：**Ubuntu 24.04 `noble/main`（`openssl 3.0.13` 源码包，免费公开至 `2029-06`）**。
   - **单一 OpenSSL ABI 红线**：`openssl-compat` 仅作为独立诊断/遗留静态运行镜像提供，**严禁被其他 OpenELS 应用栈作为基础层复用**；任何包含独立前缀 `/opt/openels/openssl/<ver>` 的镜像必须在 G3 门禁中执行 `ldd`/`readelf` 断言，确保同一进程绝不混链 `libssl.so.1.1` 与 `libssl.so.3`。
   - 镜像元数据与文档挂出高危红字边界提示：**不支持 ML-KEM/ML-DSA 后量子加密，不可直接用于公网高敏流量终结；仅限隔离内网遗留二进制退场过渡**。

---

## 三、Phase 2–4 产品路线图与核心矩阵

### 3.1 分波次落地架构图

```mermaid
flowchart LR
    P0["P2-0 文档与法务收口<br/>合入 PR #3 · 统一 SSoT<br/>双语官网落地 website/"]
    W2A["Stage 2A (零新底座速胜)<br/>OpenELS for PHP 8.2<br/>Nginx 1.24 · Redis 7.0"]
    W2B1["Stage 2B-1 (范式 A-EL 底座)<br/>AlmaLinux 9/8 锁版 + 归档镜像<br/>PostgreSQL 13 纵向切片"]
    W2B2["Stage 2B-2 (EL 长跑道全家桶)<br/>PostgreSQL 12 · Redis 6.2 · Python 3.9"]
    W2BM57["Stage 2B-3 (MySQL 5.7 SEO 专项)<br/>强前置 P2-M57 编译门禁<br/>Percona 5.7 公开源码 + 滞后看板"]
    W3["Wave 3 (按需/窄场景)<br/>Nginx 1.26 (OpenSSL 3.5)<br/>Ruby 3.2 · PHP 7.2/7.3<br/>OpenSSL 1.1.1/3.0 内网独立过渡镜像"]
    W4["Wave 4 (2027 H2–2028 雷达)<br/>PG 15 · Python 3.11 · PHP 8.3<br/>PG 16 · Python 3.12"]

    P0 --> W2A --> W2B1 --> W2B2 --> W3 --> W4
    W2A --> W2BM57 --> W3
```

### 3.2 Wave 2 聚焦交付矩阵（7 个核心新栈）

> 注：为避免维护面过早膨胀，将 `Ruby 3.2` 调整至 Wave 3 需求触发池；Wave 2 严控在 **7 个高价值栈**（3 个 Wave 2A + 3 个 Wave 2B-EL + 1 个 Wave 2B-M57，加上 Phase 1 的 4 个栈总计 11 栈以内，并配备共享守卫库控制维护成本）。

| 波次 | 产品与版本 | 官方 EOL | 实证公开上游（2026-12-16 实时核查） | 上游保障等级与维护终点 | 构建范式 | GHCR 仓库与浮动标签 | 系统 OpenSSL 层 | 架构 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Stage 2A** | **OpenELS for PHP 8.2** | `2026-12-31` | `remicollet/php-src-security`（2027-01 分支开出后切换）+ Debian 12 `bookworm-security` (`8.2.36-1~deb12u1`) 交叉核验 | 社区活跃维护 + Debian LTS `best-effort` 至 `2028-06-30` | **范式 B**（复用） | `ghcr.io/open-els/els-for-php:8.2-{cli,fpm,apache}` | Debian 12 OpenSSL `3.0.x`（原生支持） | `amd64` + `arm64` |
| **Stage 2A** | **Nginx 1.24** | `2025-04` | Ubuntu 24.04 `noble/main`（`1.24.0-2ubuntu7.23`，Security 源活跃） | **Canonical Standard Support 至 `2029-06`** | **范式 A-DEB**（复用） | `ghcr.io/open-els/nginx-compat:1.24` | Ubuntu 24.04 OpenSSL `3.0.x` *(加注公网 PQC 提示)* | `amd64` + `arm64` |
| **Stage 2A** | **Redis 7.0** *(BSD-3)* | 已 EOL | Debian 12 `bookworm-security`（`5:7.0.15-1~deb12u10`，DLA 持续更新） | **Debian 12 LTS `best-effort` 至 `2028-06-30`** *(纳入未支持清单监控)* | **范式 A-DEB**（扩展） | `ghcr.io/open-els/redis-compat:7.0` | Debian 12 OpenSSL `3.0.x` | `amd64` + `arm64` |
| **Stage 2B-1** | **PostgreSQL 13** | `2025-11-13` | AlmaLinux 9 `appstream` 非模块 Full-Life RPM（`postgresql-13.23-11.el9_9`，`2026-12-02`） | **RHEL/AlmaLinux 9 Full-Life 至 `2032-05-31`** | **范式 A-EL**（新建） | `ghcr.io/open-els/postgres-compat:13` | **EL9 OpenSSL `3.5.x`** *(支持 `X25519MLKEM768`)* | `amd64` + `arm64` |
| **Stage 2B-2** | **PostgreSQL 12** | `2024-11-14` | AlmaLinux 8 `appstream` 模块流 `postgresql:12`（`postgresql-12.22-13.el8`，`2026-12-02`） | **RHEL/AlmaLinux 8 Full-Life 至 `2029-05-31`** | **范式 A-EL**（复用） | `ghcr.io/open-els/postgres-compat:12` | EL8 OpenSSL `1.1.1k` | `amd64` + `arm64` |
| **Stage 2B-2** | **Redis 6.2** *(BSD-3)* | **`2027-04-01`** | AlmaLinux 9 `appstream` 非模块 Full-Life RPM（`redis-6.2.24-2.el9_9`，`2026-12-10`） | **RHEL/AlmaLinux 9 Full-Life 至 `2032-05-31`** | **范式 A-EL**（复用） | `ghcr.io/open-els/redis-compat:6.2` | **EL9 OpenSSL `3.5.x`** *(支持 `X25519MLKEM768`)* | `amd64` + `arm64` |
| **Stage 2B-2** | **Python 3.9** | `2025-10-31` | AlmaLinux 9 `baseos`/`appstream` 非模块系统 Python（`python3.9-3.9.25-17.el9_9.1`，`2026-12-08`） | **RHEL/AlmaLinux 9 Full-Life 至 `2032-05-31`** | **范式 A-EL**（复用） | `ghcr.io/open-els/python-compat:3.9` | **EL9 OpenSSL `3.5.x`** *(支持 `X25519MLKEM768`)* | `amd64` + `arm64` |
| **Stage 2B-3** | **MySQL 5.7** *(SEO 专项)* | `2023-10-31` | `percona/percona-server` 公开标签（现 `Percona-Server-5.7.44-60`，`5.7` 分支最近提交 `2026-06-25`） | **无硬承诺（季度公开，存在 3–6 个月滞后，动态看板透明公示）** | **范式 B-M57**（强前置门禁） | `ghcr.io/open-els/mysql-compat:5.7` *(严格隔离 8.0)* | 默认 **EL8 OpenSSL `1.1.1k`**；Debian 12 `3.0` 仅作 `P2-M57` 实测备选 | `amd64` 正式；`arm64` 实验 |

> **命名安全底线**：全系绝不发布跨大版本的 `latest` 标签；`mysql-compat:5.7` 与 `mysql-compat:8.0` 共享仓库但浮动标签严格绑定主次版本且内置双向数据字典熔断。

### 3.3 Wave 3 与 Wave 4 储备清单（不提前编码）

- **Wave 3（按需/窄场景）**：
  - `ghcr.io/open-els/nginx-compat:1.26`（Debian 13 `trixie` 至 `2030-06` 或 AlmaLinux 10 `appstream` 至 `2035-05`，OpenSSL `3.5.x`，承接公网混合 PQC 反向代理需求）。
  - `ghcr.io/open-els/ruby-compat:3.2`（Ubuntu 24.04 `noble/main` `3.2.3-1ubuntu0.24.04.9`，至 `2029-06`，按社区需求开启）。
  - `ghcr.io/open-els/openssl-compat:{1.1.1,3.0}`（严格独立镜像 + 免费公开 EL8/Ubuntu 24.04 源 + 单一 ABI 断言 + 强红字 PQC 声明）。
  - `OpenELS for PHP 7.2 / 7.3`（按需开启，需独立验证 OpenSSL 3 补丁）。
- **Wave 4（2027 H2 – 2028 日历雷达，仅接入 `openels watch` 预警）**：
  - `PostgreSQL 15`（EOL `2027-11`）、`Python 3.11`（EOL `2027-10`）、`PHP 8.3`（EOL `2027-12-31`）、`PostgreSQL 16` & `Python 3.12`（EOL `2028-10/11`）。

---

## 四、统一架构升级：范式 A-EL、不可变归档、VEX 与共享守卫库

### 4.1 范式 A-EL（AlmaLinux 8/9）真正可复现构建设计（彻底消除 `vault` 中间包缝隙）

经 `pi-review` 核查，**AlmaLinux `vault.almalinux.org/<minor>/` 仅在下一小版本发布时冻结当前小版本的最终包集合**，而活跃 `repo.almalinux.org` 会在发布新 errata 时覆盖被取代的中间 NVRA。因此，**绝不能假设 `repo → vault` 自动保证历史配方永久可复现**。

OpenELS 范式 A-EL 采用以下 **三层不可变锁版与归档机制**：
1. **正确区分 EL9 非模块 RPM 与 EL8 模块流**：
   - **EL9（`almalinux:9-minimal@sha256:...`）**：PostgreSQL 13、Redis 6.2、Python 3.9 均为 `baseos` / `appstream` 中的**标准非模块 Full-Life RPM**（`module_stream: null`），直接使用 `microdnf` + 锁定 RPM 列表安装。
   - **EL8（`almalinux:8` / 多阶段 builder）**：PostgreSQL 12 位于 `appstream` 模块流 **`postgresql:12`**（注意 `almalinux:8-minimal` 的 `microdnf` 不支持 `module enable`，因此在 `P2-EL8` 验证阶段统一采用 `almalinux:8` 完整 `dnf` 阶段下载已启用 `postgresql:12` 模块流的目标 RPM 集合并校验 SHA-256，再在精简运行时阶段离线 `rpm -Uvh` / `microdnf` 安装，确保最终运行时镜像同样极简）。
2. **发布期不可变 RPM + 全量 Copyleft SRPM 归档（满足可复现 + GPLv2 3 年承诺）**：
   - 每次原子发布前，流水线同时下载并校验 SHA-256：
     - 目标业务与依赖 RPM 的精确双架构包（记录 AlmaLinux Koji 构建 ID 永久参考链接 + SHA-256）；
     - **容器内全部 Copyleft（GPL/LGPL/AGPL）包的对应精确 `.src.rpm`**（不仅限于“关键安全包”！`almalinux:9-minimal` 全镜像约 60–90 个 RPM，其中 Copyleft SRPM 约 30–50 个；按 `base_image_digest` 去重归档基础层 SRPM 包，各应用版本仅增量归档应用层 SRPM，存入 GitHub Release / 项目不可变归档存储，杜绝 3 年内上游清理导致断链）。
   - **许可证表达式精准解析**：替换简单字符串匹配，使用结构化 **SPDX / Fedora RPM License 表达式解析器**解析 `rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\t%{LICENSE}\n'`，在 G5 门禁中强制校验 **`gpl-source-manifest.json` 中 100% 的 Copyleft 包均映射到已归档且 SHA-256 可验证的 SRPM**。
   - **历史配方离线重建回归测试**：在 CI 中定期校验历史发布配方仅凭项目归档源/锁定 SHA-256 仍可无损重建。
3. **AlmaLinux Errata / OVAL 精准 OpenVEX 映射（`rpmvercmp` 语义）**：
   - 使用 2026-12-16 实测在线的官方数据源：
     - `https://errata.almalinux.org/9/errata.full.json`、`https://errata.almalinux.org/8/errata.full.json`
     - `https://repo.almalinux.org/security/oval/org.almalinux.alsa-9.xml`、`https://repo.almalinux.org/security/oval/org.almalinux.alsa-8.xml`
   - **严禁纯字符串比对 NVRA**：`openels sbom-vex` 必须采用 **`rpmvercmp`（epoch/version/release 标准算法）** 并按 **`(name, arch, module_stream)`** 三元组匹配 ALSA 修复版本，同时以 AlmaLinux OVAL（Trivy OVAL 扫描结果）做交叉核验；任何跨流歧义或无法确定映射的 CVE 一律保守标为 `under_investigation` 并附 ALSA 证据链接。

### 4.2 声明式 Recipe Schema 扩展（`tools/openels/schema.py`）

| `upstream.kind` | 适用产品 | 核心锁定字段（仅放不可变输入，不存动态派生指标） |
| --- | --- | --- |
| `ubuntu_apt` *(已有)* | MySQL 8.0、Nginx 1.24 | `apt_snapshot`、`base_image_digest`、`packages[].{name,version,sha256}` |
| `debian_apt` *(扩展)* | Redis 7.0（及未来 Nginx 1.26） | `debian_snapshot`（`snapshot.debian.org`）、`base_image_digest`、`lts_support_tier: best_effort`、`security_support_check: true`、`packages[]` |
| `almalinux_rpm` *(新增)* | PostgreSQL 13/12、Redis 6.2、Python 3.9 | `el_major`、`el_minor`、`repo_ids`（`["baseos","appstream"]`）、`module_stream`（EL9 为 `null`，EL8 PG12 为 `"postgresql:12"`）、`packages[].{name,evr,arch,sha256,srpm,koji_build_id}`、`errata_feed_url`、`oval_url` |
| `remicollet_git` *(已有)* | OpenELS for PHP 7.4/8.0/8.1/8.2 | `repo`、`branch`、`commit_sha`、`debian_snapshot`、`patches[]` |
| `percona_git` *(新增)* | MySQL 5.7 | `repo`、`tag`（如 `Percona-Server-5.7.44-60`）、`commit_sha`、`commit_date`、`boost_tarball.{url,sha256}`、`experimental_arches` *(注：`source_lag_days` 与商业最新版本号由 `watch`/静态 API 构建期动态推导，绝不写死在锁文件中)* |

### 4.3 共享 Entrypoint 守卫库（消除 5 套 Fork 逻辑漂移）

为防止多栈扩展后维护 5–6 套互相漂移的 Shell Entrypoint，新增统一的 **Apache-2.0 共享基础守卫库 `images/common/openels-guard.sh`**，供所有新旧容器 Entrypoint `source` 复用：
- `openels_file_env()`：统一安全的 `*_FILE` 密钥加载与冲突检测；
- `openels_check_owner()`：统一数据卷属主核查与异属卷安全熔断（拒绝盲目 `chown -R`，仅在显式 `OPENELS_CHOWN_EXISTING_DATADIR=1` 时放行）；
- `openels_exec_as_user()`：统一使用系统自带 `setpriv --reuid=... --regid=... --clear-groups`（或 `runuser`）降权，**消除第三方 Go `gosu` 二进制带来的额外 Go 标准库 CVE 负担**；
- `openels_read_meta()` / `openels_write_meta()`：统一读写数据卷 `.openels-*-meta.json`（含 `distro_id`、`glibc_version`、产品主次版本）；
- **上游 Entrypoint 漂移监控**：每个产品目录记录其 `docker-library` 衍生源的精确 `upstream_entrypoint_commit`，`openels watch` 定期比对上游变更并在有安全修复时提 Issue/PR 提醒同步。

---

## 五、各产品栈 1:1 兼容性、安全熔断与工程深坑规范

### 5.1 Stage 2A：OpenELS for PHP 8.2 / Nginx 1.24 / Redis 7.0

#### ① OpenELS for PHP 8.2（`ghcr.io/open-els/els-for-php:8.2-{cli,fpm,apache}`）
- **双阶段上游衔接与回退预案**：
  - 截至 `2026-12-16`，`remicollet/php-src-security` 已确认活跃维护 `7.2–8.1` 分支，`PHP-8.2-security-backports` 预计在 `2026-12-31` 官方 EOL 后开出。
  - **衔接策略**：`2026-12` 先基于官方 `php-8.2.x` 最终版跑通模板与双架构测试（不标榜 post-EOL 补丁）；待 `remicollet` 开出 8.2 分支并落地首个安全提交后正式发布首版 ELS。**预案**：若 `remicollet` 延迟开分支，可启用 Debian 12 `bookworm-security`（实测已更新至 `8.2.36-1~deb12u1`）源码补丁队列作为备选交叉来源。
- **技术与法务**：原生支持 OpenSSL 3.0 与新版 `libxml2`，零兼容补丁；完整沿用 [docs/LEGAL_AND_COMPLIANCE.md](./LEGAL_AND_COMPLIANCE.md) 的 `els-for-php` 命名、`PHP-LICENSE-3.01` 第 4/6 条硬门禁与 `tests/test_php.py`。

#### ② Nginx 1.24（`ghcr.io/open-els/nginx-compat:1.24`）
- **官方接口对齐（对标 `nginxinc/docker-nginx`，BSD-2-Clause）**：
  - 预建固定 **`nginx`（`101:101`）**（替代 Ubuntu 默认 `www-data 33:33`）；
  - 完整保留 `/docker-entrypoint.d/`（`10-listen-on-ipv6-by-default.sh`、`20-envsubst-on-templates.sh`、`30-tune-worker-processes.sh`、`.envsh`）并保留 F5 BSD-2-Clause 版权头；
  - `/var/log/nginx/access.log → /dev/stdout`、`error.log → /dev/stderr`，优雅响应 `SIGQUIT`/`SIGTERM`；
  - 文档公示 Ubuntu 包内建模块差异（如 `njs`/`otel`）与 **OpenSSL 3.0 非 PQC 公网边界提示**。

#### ③ Redis 7.0（`redis-compat:7.0`，Debian 12 LTS）与 Redis 6.2（`redis-compat:6.2`，AlmaLinux 9）
- **许可证优势**：两者均为许可证变更前的纯 **`BSD-3-Clause`**；其中 Redis 7.0 在文档与 API 中明确标注为 **Debian 12 LTS `best-effort` 保障等级**（`openels watch` 自动核对 `debian-security-support` 未支持清单与 DLA 更新频率，一旦被 LTS 移出维护列表立即触发告警并引导用户迁移至跑道至 `2032-05` 的 `redis-compat:6.2` 或 `Valkey`）。
- **官方接口对齐（对标 `docker-library/redis`，BSD-3-Clause）**：
  - 预建固定 **`redis`（`999:999`）**、`WORKDIR /data`、`EXPOSE 6379`；通过 `openels-guard.sh` 的 `setpriv` 降权并保护 `/data` 既有异属持久化文件；
  - 清理发行版默认 `daemonize yes` 与 `bind 127.0.0.1`，支持挂载 `/usr/local/etc/redis/redis.conf`；必测 RDB/AOF 崩溃恢复、`Lua`、TLS 端口（在 Redis 6.2 EL9 实测 OpenSSL 3.5 TLS 1.3）。

### 5.2 Stage 2B-1 & 2B-2：PostgreSQL 13 / 12 与 Python 3.9

#### ④ PostgreSQL 13 & 12（`ghcr.io/open-els/postgres-compat:{13,12}`）
- **官方接口对齐（对标 `docker-library/postgres`，MIT）**：
  - 安装 RPM 前预建固定 **`postgres`（`999:999`）**（避免 AlmaLinux 默认 `UID 26` 冲突），统一 `PGDATA=/var/lib/postgresql/data`，完整支持官方环境变量与 `/docker-entrypoint-initdb.d/`（`.sh`/`.sql`/`.sql.gz`/`.sql.xz`/`.sql.zst`）。
  - 首版内置 `postgresql-contrib`（`pg_stat_statements`、`pgcrypto`、`uuid-ossp`、`pg_trgm`、`hstore`）；第三方二进制扩展（`PostGIS`/`pgvector`）不内置，提供多阶段构建示例。
- **经 `pi-review` 修正的分版本 `glibc` Collation 安全熔断（P0 级核心护栏）**：
  - **为什么必须按版本分层**：`pg_database.datcollversion`、`pg_database_collation_actual_version()` 与 `ALTER DATABASE ... REFRESH COLLATION VERSION` 均为 **PostgreSQL 15+** 新增特性，**PG 12/13 均不支持该 SQL 语法**；且 PostgreSQL 启动前无法查询系统表，仅看 `datcollate != 'C'` 还会漏判“默认库为 C 但单列/索引显式指定 `COLLATE` 或使用 ICU”的场景。
  - **OpenELS 强制执行机制**：
    1. **初始化写入元数据**：OpenELS 初始化 `PGDATA` 后写入 `$PGDATA/.openels-pgdata-meta.json`，记录 `{pg_major, distro_id, glibc_version, image_tag}`（`glibc_version` 取自 `getconf GNU_LIBC_VERSION`）。
    2. **启动前严格阻断（Pre-start Guard）**：
       - **跨主版本检查**：读取 `$PGDATA/PG_VERSION`，与当前容器主版本（`13` 或 `12`）不符立即硬阻断并提示 `pg_upgrade`；
       - **异属卷检查**：通过 `openels-guard.sh` 检查属主（拦截 UID `26` 等异属卷盲目 `chown -R`）；
       - **跨发行版 / `glibc` 变更检查**：若 `$PGDATA` 已存在 `PG_VERSION`，但**缺失 `.openels-pgdata-meta.json`**（例如从官方 Debian `postgres:13-bullseye` `glibc 2.31` 或 `postgres:13-bookworm` `glibc 2.36` 迁入的既有卷），或记录的 `glibc_version` 与当前运行镜像（EL9 `glibc 2.34` / EL8 `glibc 2.28`）不一致：
         - 默认**拒绝启动**（无论默认库 locale 是否为 `C`，彻底杜绝漏判列级 `COLLATE`！），并打印两条清晰迁移路径：
           - **推荐零风险路径**：在旧容器内执行逻辑导出 `pg_dumpall`，导入由 OpenELS 全新初始化的空 `PGDATA` 卷（完全消除底层排序规则漂移风险）；
           - **原地迁移专家路径**：完成物理备份后显式传入 `OPENELS_ALLOW_COLLATION_MIGRATION=1` 放行启动，随后立即执行对应版本的索引重建流程：
             - **PG 12**：无 libc `collversion` 跟踪，必须在维护窗口对全部受影响文本/复合 B-tree 索引执行在线 `REINDEX INDEX CONCURRENTLY`（或单库维护模式 `REINDEX DATABASE`），**绝不提示非法的 `ALTER DATABASE ... REFRESH COLLATION VERSION`**；
             - **PG 13**：先查询 `SELECT collname, collversion, pg_collation_actual_version(oid) FROM pg_collation WHERE collversion IS NOT NULL AND collversion <> pg_collation_actual_version(oid);`（注意 PG 13 仍不跟踪库默认排序规则，故默认排序规则文本索引仍须人工重建！），完成 `REINDEX INDEX CONCURRENTLY` 后对变动排序规则逐条执行 `ALTER COLLATION <name> REFRESH VERSION`，验证无误后再由运维运行 `openels-stamp-pgdata` 写入新 `glibc_version` 标记文件。
  - **G3 必测夹具**：新增真实跨 glibc 迁移测试夹具，覆盖：① 同 glibc 重启（不误伤）；② 无标记文件 Debian 11/12 卷挂入 EL9（必阻断）；③ 默认 `C` 库 + 列级 `COLLATE "en_US.utf8"` 唯一索引与 ICU 排序规则校验。

#### ⑤ Python 3.9（`ghcr.io/open-els/python-compat:3.9`）
- 基于 `almalinux:9-minimal` 安装 `python3`（`3.9.25`）与 `python3-pip`，建立 `/usr/local/bin/python` 与 `/usr/local/bin/pip` 兼容软链，保留 `venv`、`sqlite3`、`ctypes`、`ssl`（链接 EL9 **OpenSSL `3.5.x`**）。
- 提供精简运行时标签（`3.9-slim` / `3.9`）与含 `python3-devel`/`gcc` 编译依赖的 `-dev` 变体；明确公示 `glibc 2.34` 对应 `manylinux_2_17` 至 `manylinux_2_34` wheel 兼容范围。

### 5.3 Stage 2B-3：MySQL 5.7（高 SEO 流量专项 — Percona 公开源码）

#### 1. 强制前置验证门禁 `P2-M57`（未全绿不进入发布流）
- **底座策略（低风险优先）**：
  - 2026-12-16 一手源码核查证实：`Percona-Server-5.7.44-60/cmake/ssl.cmake`（L118、L263–269、L362–369）已包含 OpenSSL 3 版本解析、`OPENSSL_SUPPRESS_DEPRECATED` 与警告降级宏，且 `cmake/boost.cmake` 锁定 `boost_1_59_0.tar.gz`。
  - 但由于 MySQL/Percona 5.7 生态长期以 OpenSSL 1.1.1 为主战场，**`P2-M57` 默认以 AlmaLinux 8（`openssl 1.1.1k`，免费维护至 `2029-05-31` + `gcc-toolset`）作为首选低风险底座**；Debian 12（OpenSSL 3.0）仅作为实测备选，只有在其满足“零侵入加密补丁 + MTR TLS/认证/复制套件 100% 通过”时才考虑替代 EL8。
- **Boost 依赖供应链锁定**：绝不依赖 Percona `cmake/boost.cmake` 中写死的明文 `http://` 下载地址；构建期从 HTTPS 官方 Boost 归档或项目锁定镜像拉取 `boost_1_59_0.tar.gz` 并强校验 SHA-256。
- **编译隔离与架构分级**：`amd64` 为正式发布通道（启用 `ccache` + 并行度按内存动态限流防 OOM）；`arm64` 仅作为独立 `experimental` 标签构建与验证，不阻断 `amd64` 正常发版。

#### 2. 双向防呆、动态滞后看板与诚实 OpenVEX
- **官方 `mysql:5.7.44` 接口对齐 + 反向熔断**：固定 `UID/GID 999:999`，对齐 `/etc/mysql/conf.d/` 最高优先级、8 个官方环境变量、`/docker-entrypoint-initdb.d/` 与 `mysql_native_password`；Entrypoint 启动前若检测到 8.0 数据字典特征（`mysql.ibd`），**立即熔断拒绝启动**，防止误挂 8.0 卷造成损坏。
- **滞后天数动态推导（不写死在 Recipe 中）**：
  - `recipes/mysql/5.7.yaml` 仅锁定不可变事实：`tag`、`commit_sha`、`commit_date`、`boost_tarball.sha256`、`base_image_digest`。
  - `openels watch` 与静态 API 构建器在生成 `/api/v1/mysql/5.7.json` 时，**动态抓取** Percona 5.7 Release Notes 页面获取最新商业发布号与日期，实时计算 `source_lag_days` 并附带 `computed_at` 与权威来源 URL；若上游页面不可达，明确输出 `upstream_commercial_status: "unavailable"` 而非显示过期假数据。
- **诚实 OpenVEX**：仅将 Percona Release Notes 与 Git Commit Diff 可交叉核验的修复标为 `fixed`；未枚举映射的 Oracle CPU CVE 一律诚实标为 `under_investigation` 并附 Percona 官方公告链接。
- **SEO 内容联动矩阵**：配合双语 V01 官网，同步建设 `/mysql-5-7-eol/`、`/php-8-2-eol/`、`/redis-6-2-eol/`、`/postgres-13-eol/` 与 `/pqc-openssl-3-5-guide/` 五大高搜索意图技术专题页。

---

## 六、法务、许可证与商标合规扩展矩阵

> **`P2-0` 强制前置动作**：在任何 Wave 2 代码合入前，必须将下表同步回写至单一真相源 [docs/LEGAL_AND_COMPLIANCE.md](./LEGAL_AND_COMPLIANCE.md)，并在早期 Phase 0/1 历史基线文档（`OPENELS_ARCHITECTURE_AND_PHASE0_1_PLAN.md`）的旧 L1（`web-runtime`）、旧 Phase 2（PG14）及旧 Phase 4（Freexian）章节顶部加注 `Superseded` 指向最新真相源，消除跨文档门禁冲突。

| 产品栈 | 主软件许可 | Entrypoint 衍生源与许可 | 仓库命名与商标防线 | 必须内置 `/usr/share/doc/openels/` 与源码义务 |
| --- | --- | --- | --- | --- |
| **OpenELS for PHP 8.2** | `PHP-3.01` + `Zend` | `docker-library/php` (`MIT`) + `openels-guard.sh` (`Apache-2.0`) | 严格遵循 `els-for-php`（`PHP-3.01` Clause 4 & 6） | `PHP-LICENSE-3.01`, `ZEND-LICENSE`, `UPSTREAM-NEWS`, `DOCKER-SCRIPTS-LICENSE.MIT`, `SOURCE-OFFER.txt` + 全量 OS GPL 清册 |
| **Nginx 1.24** | `BSD-2-Clause` | `nginxinc/docker-nginx` (`BSD-2-Clause`) + `openels-guard.sh` | `nginx-compat`（声明与 F5/NGINX 无关） | `LICENSE.NGINX`, `DOCKER-NGINX-LICENSE`, `SOURCE-OFFER.txt` + Ubuntu 快照全量 GPL 清册 |
| **Redis 7.0 / 6.2** | **`BSD-3-Clause`** | `docker-library/redis` (`BSD-3-Clause`) + `openels-guard.sh` | `redis-compat`（声明与 Redis Ltd. 无关，注明 BSD-3 边界） | `LICENSE.REDIS-BSD3`, `DOCKER-REDIS-LICENSE`, `SOURCE-OFFER.txt` + Debian/EL 全量 Copyleft 源码归档 |
| **PostgreSQL 13 / 12** | `PostgreSQL` | `docker-library/postgres` (`MIT`) + `openels-guard.sh` | `postgres-compat`（声明与 PGDG 无关） | `LICENSE.POSTGRESQL`, `DOCKER-POSTGRES-LICENSE`, `SOURCE-OFFER.txt` + EL 全量 Copyleft SRPM 归档 |
| **Python 3.9** | `PSF-2.0` | `docker-library/python` (`MIT`) + `openels-guard.sh` | `python-compat`（声明与 PSF 无关） | `LICENSE.PSF`, `DOCKER-PYTHON-LICENSE`, `SOURCE-OFFER.txt` + EL 全量 Copyleft SRPM 归档 |
| **MySQL 5.7** | `GPL-2.0-only` | `docker-library/mysql` (`GPL-2.0-only`, 含 §2(a) 修改头) + `openels-guard.sh` | `mysql-compat:5.7`（声明与 Oracle/Percona 无关） | `LICENSE.GPLv2`, `PERCONA-NOTICE`, `SOURCE-OFFER.txt` + GitHub Release 完整 Percona 5.7 源码/Boost/EL8 全量 Copyleft SRPM 归档 |

---

## 七、质量门禁（G1–G6）、CI 治理与多栈可持续维护机制

### 7.1 扩展统一发布门禁（G1–G6）

- **G1 配方与文档一致性校验**：`openels validate` 扩展支持 `debian_apt`、`almalinux_rpm`、`percona_git`；新增跨文档一致性检查（验证 `recipes/` 产品清单、`LEGAL_AND_COMPLIANCE.md` 中的 `SOURCE-OFFER.txt` 路径与命名规则保持单一真相源）。
- **G2 双架构构建与 OS 漏洞零容忍**：原生 `ubuntu-24.04` + `ubuntu-24.04-arm` 构建；Trivy 扫描 Ubuntu/Debian/AlmaLinux OS 层（含 AlmaLinux OVAL），可修复 `CRITICAL`/`HIGH` 零容忍。
- **G3 1:1 兼容、ABI 与熔断自动化测试**：覆及 UID/GID、环境变量、init 脚本、重启幂等、`SIGKILL` 崩溃恢复、PG12/13 分版本 `glibc` Collation 夹具（含列级 `COLLATE` 与 ICU）、MySQL 5.7/8.0 双向数据字典熔断、EL9 OpenSSL `3.5.x` 断言及 `ldd`/`readelf` 单一 OpenSSL ABI 检查。
- **G4 签名、SBOM、全量源码归档与诚实 OpenVEX**：延续原子发布流（临时 Digest 复测 → 归档全量 Copyleft SRPM/源码 → Cosign OIDC 签名绑定 `release.yml@refs/heads/main` → SLSA Build L2 Provenance → SPDX 2.3 SBOM → `rpmvercmp` / OVAL 交叉校验的 OpenVEX）。
- **G5 法务与归档完整度硬检**：核验 `/usr/share/doc/openels/` 许可证文本、PHP Clause 4/6 禁词、以及 `gpl-source-manifest.json` 中 **100% Copyleft 包均存在可检索的归档源码 SHA-256**。
- **G6 真实场景组合 QA（多发行版隔离 QA 虚拟机矩阵）**：
  - **场景 A（LNMP 存量组合）**：`nginx-compat:1.24` + `els-for-php:8.2-fpm` + `mysql-compat:8.0` + `redis-compat:7.0`（WordPress + Redis Object Cache 2 小时压测 + 断电恢复）。
  - **场景 B（5.7 原地替换与反向防呆）**：官方 `mysql:5.7.44` 初始化真实表与存储过程 → 原地切换 `mysql-compat:5.7` 校验数据一致性，并验证反向挂载 8.0 卷必触发熔断。
  - **场景 C（企业 Python + PostgreSQL + Redis 6.2 组合）**：`python-compat:3.9` + `postgres-compat:13` + `redis-compat:6.2`（验证 EL9 OpenSSL 3.5 TLS 连接、Debian→EL9 Collation 熔断触发与安全恢复流程）。

### 7.2 防止多栈维护失控的 4 条运营护栏

1. **变更精准触发 + 公共层全量触发**：单栈配方/Dockerfile 变更仅跑命中栈的构建与 G1–G5；**一旦改动 `tools/` 或 `images/common/openels-guard.sh`，强制触发全栈矩阵验证**（取消仅抽测 3 栈的弱金丝雀策略，防止共享守卫库回退漏测）。
2. **Watch PR 按单栈独立隔离**：每次安全更新按单产品线提 PR，严禁 10 栈打包进同一 PR。
3. **重编译栈异步解耦**：`MySQL 5.7` 仅在检测到新 `Percona-Server-5.7.44-*` 公开标签或基础镜像安全更新时触发重编，不拖慢日常轻量栈回归。
4. **明确单栈准退与降级机制**：每个栈在配方元数据中标注 `maintenance_tier`（`tier1_enterprise_lts` / `tier2_community_best_effort` / `tier3_lagged_source`）与退出条件（例如上游公开维护中断超过 9 个月、Debian LTS 移除该包或上游跑道剩余不足 6 个月时，自动在静态 API 与官网标记 `deprecated` 并停止宣称活跃维护）。

---

## 八、修正后的务实分阶段排期与验收里程碑

| 阶段 | 核心交付物 | 强制前置/验收条件 | 务实预估周期 |
| --- | --- | --- | --- |
| **P2-0：Phase 1 收口与文档 SSoT 统一** | 合入 PR #3；双语 V01 官网工程化落入 `website/`；更新 `LEGAL_AND_COMPLIANCE.md` 覆盖 Phase 2 全栈并标记旧架构草案 `superseded` | PR #3 合入；官网构建与 `/api/v1/*.json` 绿灯；`openels validate` 文档一致性检查通过 | **3–4 天** |
| **Stage 2A：零新底座速胜 + 共享守卫库** | 抽出 `images/common/openels-guard.sh`；上线 `OpenELS for PHP 8.2`、`Nginx 1.24`、`Redis 7.0` | `debian_apt` + `debian-security-support` 监控就绪；全栈通过双架构 G1–G5 + QA 虚拟机场景 A | **1 周** |
| **Stage 2B-1：范式 A-EL 底座与 PG 13 切片** | `almalinux_rpm` Schema、不可变 RPM+全量 Copyleft SRPM 归档、`rpmvercmp`+OVAL VEX 解析、`PostgreSQL 13` 纵向切片 | 历史配方离线重建验证通过；PG 13 分版本 `glibc` Collation 熔断（含列级 `COLLATE`/ICU 夹具）全绿；首次 EL9 原子发版成功 | **1.5 周** |
| **Stage 2B-2：EL 长跑道全家桶** | `PostgreSQL 12`（含 EL8 `dnf` 模块流构建验证）、`Redis 6.2`、`Python 3.9` | 全部通过 G1–G5 + QA 虚拟机场景 C（含 EL9 OpenSSL `3.5.x` TLS 实测） | **1.5 周** |
| **Stage 2B-3：MySQL 5.7 SEO 专项** | 完成 `P2-M57`（EL8 默认 / Debian 12 备选编译实测 + Boost 1.59 SHA-256 锁定）→ 发布 `mysql-compat:5.7` (`amd64` 正式 + `arm64` 实验) + 5 大 SEO 专题页 | MTR 核心套件、5.7.44 原地替换、反向 8.0 熔断、动态滞后 API 与诚实 VEX 全数验收通过 | **2 周** |
| **Wave 3：窄场景按需扩展** | 按社区拉取数据与诉求按需推进 `Nginx 1.26`（OpenSSL 3.5）、`Ruby 3.2`、`PHP 7.2/7.3`、`OpenSSL 1.1.1/3.0` 内网独立过渡镜像 | 严格执行对应准入与 PQC / 单一 ABI 红线 | **按需排期** |
