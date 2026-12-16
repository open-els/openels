from __future__ import annotations

import lzma
import re
import xml.etree.ElementTree as ET
import zlib
from dataclasses import dataclass

RPM_EVR_RE = re.compile(r"^(?:(?P<epoch>\d+):)?(?P<version>[A-Za-z0-9._~^+]+)-(?P<release>[A-Za-z0-9._~^+]+)$")
RPM_MODULE_REL_RE = re.compile(r"\.module_el\d")
ALSA_ID_RE = re.compile(r"\bALSA-\d{4}:\d+\b")
CVE_ID_EXTRACT_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
DEFAULT_MAX_DECOMPRESSED_BYTES = 128 * 1024 * 1024

# Copyleft license family tokens in SPDX 2.x/3.x and legacy Fedora RPM short-names.
# Evaluated after stripping trailing 'WITH <exception>' / 'with exceptions'.
_COPYLEFT_ATOM_RE = re.compile(
    r"^(?:"
    r"A?L?GPL(?:v?[0-9]+(?:\.[0-9]+)?\+?|-[0-9]+(?:\.[0-9]+)?(?:\+|-only|-or-later)?|\+)?|"
    r"GFDL(?:v?[0-9]+(?:\.[0-9]+)?\+?|-[0-9]+(?:\.[0-9]+)?(?:-no-invariants)?(?:\+|-only|-or-later)?|\+)?|"
    r"MPL(?:v?[0-9]+(?:\.[0-9]+)?|-[0-9]+(?:\.[0-9]+)?)|"
    r"CDDL(?:-[0-9.]+)?|"
    r"EUPL(?:-[0-9.]+)?|"
    r"EPL(?:-[0-9.]+)?|"
    r"CPL(?:-[0-9.]+)?|"
    r"CECILL(?:-[0-9.A-Z]+)?|"
    r"OSL(?:-[0-9.]+)?|"
    r"QPL(?:-[0-9.]+)?|"
    r"SLEEPYCAT|"
    r"CC-BY-SA(?:-[0-9.]+)?"
    r")$",
    re.IGNORECASE,
)

# Explicit allowlist of known permissive / public-domain SPDX & Fedora RPM license atoms.
# Any atom matching neither _COPYLEFT_ATOM_RE nor _PERMISSIVE_ATOM_RE fails CLOSED as copyleft.
_PERMISSIVE_ATOM_RE = re.compile(
    r"^(?:"
    r"MIT(?:-[A-Za-z0-9.]+)?|"
    r"0BSD|"
    r"BSD(?:-[0-9]-Clause(?:-[A-Za-z0-9.]+)?|\s+with\s+advertising)?|"
    r"Apache-[0-9.]+|ASL\s+[0-9.]+|AFL(?:-[0-9.]+)?|"
    r"ISC|Expat|PostgreSQL|Python(?:-[0-9.]+)?|PSF(?:-[0-9.]+)?|"
    r"Public\s+Domain|LicenseRef-Fedora-Public-Domain|Unlicense|CC0(?:-[0-9.]+)?|WTFPL|"
    r"Artistic(?:\s+[0-9.]+|-[0-9.]+)?|"
    r"zlib(?:-acknowledgement)?|Boost|BSL-[0-9.]+|bzip2(?:-[0-9.]+)?|"
    r"OLDAP-[0-9.]+|OpenSSL|SSLeay|Curl|Libpng|FTL|NCSA|W3C|NTP|Sendmail|Xnet|"
    r"TTWL|UCD|Unicode(?:-[A-Za-z0-9.-]+)?|FSFAP|FSFUL|HPND|CMU-Mach|SunPro|Inner-Net(?:-[0-9.]+)?|"
    r"X11|HSRL|RSA(?:-MD)?|Beerware|ZPL(?:-[0-9.]+)?|SGI(?:-B-[0-9.]+)?|Spencer(?:-[0-9]+)?|"
    r"TCL|JSON|Info-ZIP|Qhull|Khronos|SMLNJ|StandardML-NJ|Fair|Interbase|Ruby"
    r")$",
    re.IGNORECASE,
)

_XML_FORBIDDEN_ENTITY_RE = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


def decompress_bounded(
    data: bytes,
    href: str,
    *,
    max_bytes: int = DEFAULT_MAX_DECOMPRESSED_BYTES,
) -> bytes:
    """Decompress .gz / .xz / raw XML repodata while enforcing a strict maximum output byte cap."""
    if href.endswith(".gz"):
        decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = decomp.decompress(data, max_bytes + 1)
        if len(out) > max_bytes or decomp.unconsumed_tail:
            raise ValueError(f"Decompressed payload for {href!r} exceeds limit of {max_bytes} bytes")
        tail = decomp.flush(max_bytes + 1 - len(out))
        if len(out) + len(tail) > max_bytes:
            raise ValueError(f"Decompressed payload for {href!r} exceeds limit of {max_bytes} bytes")
        if not decomp.eof:
            raise ValueError(f"Truncated or incomplete gzip stream for {href!r}")
        return out + tail
    if href.endswith(".xz"):
        decomp_xz = lzma.LZMADecompressor()
        out = decomp_xz.decompress(data, max_length=max_bytes + 1)
        if len(out) > max_bytes or not decomp_xz.eof:
            raise ValueError(f"Decompressed payload for {href!r} exceeds limit of {max_bytes} bytes")
        return out
    if href.endswith(".xml"):
        if len(data) > max_bytes:
            raise ValueError(f"XML payload for {href!r} exceeds limit of {max_bytes} bytes")
        return data
    raise RuntimeError(f"Unsupported repodata compression format: {href!r}")


def _safe_xml_fromstring(xml_bytes: bytes) -> ET.Element:
    """Parse XML bytes after rejecting DOCTYPE/ENTITY declarations across the full buffer."""
    if _XML_FORBIDDEN_ENTITY_RE.search(xml_bytes):
        raise ValueError("Refusing XML payload containing DOCTYPE or ENTITY declarations")
    return ET.fromstring(xml_bytes)


def split_rpm_evr(evr: str) -> tuple[int, str, str]:
    """Split an RPM EVR string ('[epoch:]version-release') into (epoch, version, release)."""
    m = RPM_EVR_RE.match(evr.strip())
    if not m:
        raise ValueError(f"Invalid RPM EVR string: {evr!r}")
    epoch = int(m.group("epoch")) if m.group("epoch") is not None else 0
    return epoch, m.group("version"), m.group("release")


def extract_rpm_upstream_version(evr: str) -> str:
    """Extract the upstream version segment from an RPM EVR string (e.g. '0:13.23-11.el9_9' -> '13.23')."""
    _, version, _ = split_rpm_evr(evr)
    return version


def format_el_immutable_tag(evr: str, revision: int) -> str:
    """Format a deterministic OCI immutable tag from an RPM EVR and OpenELS build revision."""
    if revision < 1:
        raise ValueError(f"revision must be >= 1, got {revision}")
    epoch, version, release = split_rpm_evr(evr)
    base = f"{version}-{release}" if epoch == 0 else f"{epoch}.{version}-{release}"
    sanitized = re.sub(r"[^A-Za-z0-9._-]", "-", base)
    return f"{sanitized}-r{revision}"


def _is_rpm_alnum(ch: str) -> bool:
    return ("a" <= ch <= "z") or ("A" <= ch <= "Z") or ("0" <= ch <= "9")


def _is_rpm_digit(ch: str) -> bool:
    return "0" <= ch <= "9"


def _is_rpm_alpha(ch: str) -> bool:
    return ("a" <= ch <= "z") or ("A" <= ch <= "Z")


def rpmvercmp(a: str, b: str) -> int:
    """Compare two RPM version or release segments following RPM's rpmvercmp.c semantics.

    Returns -1 if a < b, 0 if a == b, 1 if a > b.
    Correctly handles tilde ('~' sorts before everything including EOS), caret ('^' sorts
    after EOS and before any other token), numeric > alpha precedence, and leading zeros.
    """
    if a == b:
        return 0

    la, lb = len(a), len(b)
    ia, ib = 0, 0

    while ia < la or ib < lb:
        while ia < la and not _is_rpm_alnum(a[ia]) and a[ia] not in ("~", "^"):
            ia += 1
        while ib < lb and not _is_rpm_alnum(b[ib]) and b[ib] not in ("~", "^"):
            ib += 1

        # Handle tilde (~): sorts strictly before anything else, including end-of-string
        a_tilde = ia < la and a[ia] == "~"
        b_tilde = ib < lb and b[ib] == "~"
        if a_tilde or b_tilde:
            if not a_tilde:
                return 1
            if not b_tilde:
                return -1
            ia += 1
            ib += 1
            continue

        # Handle caret (^): sorts after end-of-string, before any other segment
        a_caret = ia < la and a[ia] == "^"
        b_caret = ib < lb and b[ib] == "^"
        if a_caret or b_caret:
            if ia >= la:
                return -1
            if ib >= lb:
                return 1
            if not a_caret:
                return 1
            if not b_caret:
                return -1
            ia += 1
            ib += 1
            continue

        if ia >= la or ib >= lb:
            break

        # Extract contiguous digit or ASCII alpha segment
        if _is_rpm_digit(a[ia]):
            sa = ia
            while ia < la and _is_rpm_digit(a[ia]):
                ia += 1
            if not _is_rpm_digit(b[ib]):
                # Numeric segments always sort newer than alphabetic segments
                return 1
            sb = ib
            while ib < lb and _is_rpm_digit(b[ib]):
                ib += 1
            na = a[sa:ia].lstrip("0")
            nb = b[sb:ib].lstrip("0")
            if len(na) != len(nb):
                return 1 if len(na) > len(nb) else -1
            if na != nb:
                return 1 if na > nb else -1
        else:
            sa = ia
            while ia < la and _is_rpm_alpha(a[ia]):
                ia += 1
            if _is_rpm_digit(b[ib]):
                return -1
            sb = ib
            while ib < lb and _is_rpm_alpha(b[ib]):
                ib += 1
            sa_str = a[sa:ia]
            sb_str = b[sb:ib]
            if sa_str != sb_str:
                return 1 if sa_str > sb_str else -1

    if ia >= la and ib >= lb:
        return 0
    return -1 if ia >= la else 1


def compare_rpm_evr(evr_a: str, evr_b: str) -> int:
    """Compare two full RPM EVR strings ('[epoch:]version-release').

    Returns -1 if evr_a < evr_b, 0 if equal, 1 if evr_a > evr_b.
    """
    ea, va, ra = split_rpm_evr(evr_a)
    eb, vb, rb = split_rpm_evr(evr_b)
    if ea != eb:
        return -1 if ea < eb else 1
    cmp_v = rpmvercmp(va, vb)
    if cmp_v != 0:
        return cmp_v
    return rpmvercmp(ra, rb)


@dataclass(frozen=True)
class LicenseEvalResult:
    expression: str
    requires_copyleft: bool
    contains_any_copyleft: bool
    atoms: tuple[str, ...]
    copyleft_atoms: tuple[str, ...]
    parse_error: str | None = None


def _normalize_license_atom(raw_atom: str) -> str:
    """Normalize an SPDX / Fedora license atom while preserving its base license family."""
    cleaned = " ".join(raw_atom.strip().split())
    # Preserve 'BSD with advertising' as a single legacy Fedora permissive identifier
    if re.fullmatch(r"BSD\s+with\s+advertising", cleaned, flags=re.IGNORECASE):
        return cleaned
    # Strip SPDX WITH <exception> or legacy 'with <x> exception(s)' case-insensitively
    cleaned = re.split(r"\s+with\s+", cleaned, maxsplit=1, flags=re.IGNORECASE)[0].strip()
    return cleaned


def is_copyleft_license_atom(raw_atom: str) -> bool:
    """Return True if a single SPDX/Fedora license atom imposes copyleft source obligations."""
    norm = _normalize_license_atom(raw_atom)
    if not norm:
        return True
    return bool(_COPYLEFT_ATOM_RE.match(norm))


def is_known_permissive_license_atom(raw_atom: str) -> bool:
    """Return True if a single SPDX/Fedora license atom is explicitly recognized as permissive."""
    norm = _normalize_license_atom(raw_atom)
    if not norm:
        return False
    return bool(_PERMISSIVE_ATOM_RE.match(norm))


def _tokenize_license_expr(expr: str) -> list[tuple[str, str]]:
    """Tokenize an SPDX / Fedora RPM license expression without splitting hyphenated IDs.

    Standalone 'AND'/'and' and 'OR'/'or' (separated by whitespace or parentheses, never hyphens)
    become boolean operators; parentheses become LP/RP; multi-word atoms like 'Public Domain',
    'BSD with advertising', 'Artistic 2.0', or 'LGPL-2.1-or-later WITH GCC-exception-2.0'
    are preserved intact as single ATOM tokens.
    """
    tokens: list[tuple[str, str]] = []
    buf: list[str] = []
    i = 0
    n = len(expr)

    def flush_buf() -> None:
        text = " ".join("".join(buf).split())
        if text:
            tokens.append(("ATOM", text))
        buf.clear()

    while i < n:
        ch = expr[i]
        if ch == "(":
            flush_buf()
            tokens.append(("LP", "("))
            i += 1
            continue
        if ch == ")":
            flush_buf()
            tokens.append(("RP", ")"))
            i += 1
            continue

        # Check for standalone operator AND/OR delimited by start/whitespace/paren on BOTH sides
        prev_ok = i == 0 or expr[i - 1].isspace() or expr[i - 1] in "()"
        if prev_ok:
            rem = expr[i:]
            m_op = re.match(r"(AND|OR)(?=$|\s|[()])", rem, flags=re.IGNORECASE)
            if m_op:
                flush_buf()
                op = m_op.group(1).upper()
                tokens.append((op, op))
                i += len(m_op.group(1))
                continue

        buf.append(ch)
        i += 1

    flush_buf()
    return tokens


def evaluate_rpm_license(expr: str) -> LicenseEvalResult:
    """Parse and evaluate an SPDX / Fedora RPM %{LICENSE} expression via recursive-descent AST.

    Boolean semantics (SPDX 2.x/3.x precedence: parentheses > AND > OR):
      - A AND B: licensee must comply with BOTH -> copyleft required if A or B requires copyleft.
      - A OR B:  licensee may choose ONE -> copyleft required only if BOTH A and B require copyleft.
    Fails closed (requires_copyleft=True) on empty or syntactically malformed expressions.
    """
    stripped = (expr or "").strip()
    if not stripped:
        return LicenseEvalResult(
            expression=stripped,
            requires_copyleft=True,
            contains_any_copyleft=True,
            atoms=(),
            copyleft_atoms=(),
            parse_error="empty license expression (fail-closed)",
        )

    toks = _tokenize_license_expr(stripped)
    atoms = tuple(val for kind, val in toks if kind == "ATOM")
    unknown_atoms = tuple(
        a for a in atoms if not is_copyleft_license_atom(a) and not is_known_permissive_license_atom(a)
    )
    # Fail closed on unrecognized license atoms: treat them as copyleft and surface a warning
    copyleft_atoms = tuple(a for a in atoms if is_copyleft_license_atom(a) or a in unknown_atoms)
    contains_any = bool(copyleft_atoms)

    if not toks:
        return LicenseEvalResult(
            expression=stripped,
            requires_copyleft=True,
            contains_any_copyleft=True,
            atoms=(),
            copyleft_atoms=(),
            parse_error="no tokens parsed (fail-closed)",
        )

    idx = 0

    def parse_or() -> bool:
        nonlocal idx
        val = parse_and()
        while idx < len(toks) and toks[idx][0] == "OR":
            idx += 1
            rhs = parse_and()
            val = val and rhs
        return val

    def parse_and() -> bool:
        nonlocal idx
        val = parse_primary()
        while idx < len(toks) and toks[idx][0] == "AND":
            idx += 1
            rhs = parse_primary()
            val = val or rhs
        return val

    def parse_primary() -> bool:
        nonlocal idx
        if idx >= len(toks):
            raise ValueError("unexpected end of license expression")
        kind, val = toks[idx]
        if kind == "LP":
            idx += 1
            inner = parse_or()
            if idx >= len(toks) or toks[idx][0] != "RP":
                raise ValueError("missing closing ')' in license expression")
            idx += 1
            return inner
        if kind == "ATOM":
            idx += 1
            return is_copyleft_license_atom(val) or not is_known_permissive_license_atom(val)
        raise ValueError(f"unexpected token {kind}:{val!r} in license expression")

    try:
        req = parse_or()
        if idx != len(toks):
            raise ValueError(f"trailing unexpected token {toks[idx]!r}")
        warn = (
            f"unrecognized license atom(s) treated fail-closed as copyleft: {list(unknown_atoms)}"
            if unknown_atoms
            else None
        )
        return LicenseEvalResult(
            expression=stripped,
            requires_copyleft=req,
            contains_any_copyleft=contains_any,
            atoms=atoms,
            copyleft_atoms=copyleft_atoms,
            parse_error=warn,
        )
    except ValueError as exc:
        # Fail closed on malformed license expressions so Copyleft SRPMs are never silently dropped
        return LicenseEvalResult(
            expression=stripped,
            requires_copyleft=True,
            contains_any_copyleft=True,
            atoms=atoms,
            copyleft_atoms=copyleft_atoms,
            parse_error=str(exc),
        )


@dataclass(frozen=True)
class RepoDataEntry:
    data_type: str
    href: str
    checksum_type: str
    checksum: str
    open_checksum: str | None
    size: int | None


@dataclass(frozen=True)
class RpmRepoPackage:
    name: str
    arch: str
    epoch: int
    version: str
    release: str
    evr: str
    checksum_type: str
    checksum: str
    size: int
    location_href: str
    sourcerpm: str
    license_expr: str
    is_modular: bool


def parse_repomd_xml(xml_bytes: bytes) -> dict[str, RepoDataEntry]:
    """Parse an RPM repository repomd.xml into a mapping by data type (e.g. 'primary')."""
    root = _safe_xml_fromstring(xml_bytes)
    ns = {"r": "http://linux.duke.edu/metadata/repo"}
    entries: dict[str, RepoDataEntry] = {}
    for data_el in root.findall("r:data", ns):
        dtype = data_el.attrib.get("type", "").strip()
        loc_el = data_el.find("r:location", ns)
        csum_el = data_el.find("r:checksum", ns)
        open_el = data_el.find("r:open-checksum", ns)
        size_el = data_el.find("r:size", ns)
        if not dtype or loc_el is None or csum_el is None or not csum_el.text:
            continue
        href = loc_el.attrib.get("href", "").strip()
        if not href:
            continue
        entries[dtype] = RepoDataEntry(
            data_type=dtype,
            href=href,
            checksum_type=csum_el.attrib.get("type", "").lower(),
            checksum=csum_el.text.strip().lower(),
            open_checksum=open_el.text.strip().lower() if open_el is not None and open_el.text else None,
            size=int(size_el.text.strip()) if size_el is not None and size_el.text else None,
        )
    return entries


def parse_primary_xml(xml_bytes: bytes) -> list[RpmRepoPackage]:
    """Parse an RPM repository primary.xml into structured RpmRepoPackage records."""
    root = _safe_xml_fromstring(xml_bytes)
    ns = {
        "c": "http://linux.duke.edu/metadata/common",
        "rpm": "http://linux.duke.edu/metadata/rpm",
    }
    packages: list[RpmRepoPackage] = []
    for pkg in root.findall("c:package", ns):
        name = pkg.findtext("c:name", default="", namespaces=ns).strip()
        arch = pkg.findtext("c:arch", default="", namespaces=ns).strip()
        ver_el = pkg.find("c:version", ns)
        csum_el = pkg.find("c:checksum", ns)
        loc_el = pkg.find("c:location", ns)
        size_el = pkg.find("c:size", ns)
        fmt_el = pkg.find("c:format", ns)
        if not name or not arch or ver_el is None or csum_el is None or loc_el is None or not csum_el.text:
            continue
        epoch = int(ver_el.attrib.get("epoch", "0"))
        ver = ver_el.attrib.get("ver", "").strip()
        rel = ver_el.attrib.get("rel", "").strip()
        if not ver or not rel:
            continue
        evr = f"{epoch}:{ver}-{rel}"
        srpm = fmt_el.findtext("rpm:sourcerpm", default="", namespaces=ns).strip() if fmt_el is not None else ""
        lic = fmt_el.findtext("rpm:license", default="", namespaces=ns).strip() if fmt_el is not None else ""
        size = int(size_el.attrib.get("package", "0")) if size_el is not None else 0
        packages.append(
            RpmRepoPackage(
                name=name,
                arch=arch,
                epoch=epoch,
                version=ver,
                release=rel,
                evr=evr,
                checksum_type=csum_el.attrib.get("type", "").lower(),
                checksum=csum_el.text.strip().lower(),
                size=size,
                location_href=loc_el.attrib.get("href", "").strip(),
                sourcerpm=srpm,
                license_expr=lic,
                is_modular=bool(RPM_MODULE_REL_RE.search(rel)),
            )
        )
    return packages


@dataclass(frozen=True)
class OvalAdvisoryFix:
    alsa_id: str
    cves: tuple[str, ...]
    package_fixes: tuple[tuple[str, str, tuple[str, ...]], ...]  # (pkg_name, fixed_evr, arches)


def parse_almalinux_oval_xml(
    xml_bytes: bytes,
    target_packages: set[str],
    module_stream: str | None = None,
) -> dict[str, OvalAdvisoryFix]:
    """Parse AlmaLinux OVAL XML and extract ALSA patch definitions affecting target_packages.

    Filters strictly by module_stream semantics:
      - When module_stream is None, excludes modular EVRs ('.module_el*') and modular advisory titles.
      - When module_stream is set (e.g. 'postgresql:12'), requires modular EVRs matching that stream.
    Returns mapping {alsa_id: OvalAdvisoryFix}.
    """
    root = _safe_xml_fromstring(xml_bytes)
    ns = {
        "d": "http://oval.mitre.org/XMLSchema/oval-definitions-5",
        "r": "http://oval.mitre.org/XMLSchema/oval-definitions-5#linux",
    }

    objects: dict[str, str] = {}
    for obj in root.findall(".//r:rpminfo_object", ns):
        oid = obj.attrib.get("id", "")
        name = obj.findtext("r:name", default="", namespaces=ns).strip()
        if oid and name:
            objects[oid] = name

    states: dict[str, tuple[str, tuple[str, ...]]] = {}
    for st in root.findall(".//r:rpminfo_state", ns):
        sid = st.attrib.get("id", "")
        evr_el = st.find("r:evr", ns)
        if not sid or evr_el is None or not evr_el.text:
            continue
        if evr_el.attrib.get("operation") not in (None, "less than"):
            continue
        evr_val = evr_el.text.strip()
        arch_text = st.findtext("r:arch", default="", namespaces=ns).strip()
        arches = tuple(a.strip() for a in arch_text.split("|") if a.strip()) if arch_text else ()
        states[sid] = (evr_val, arches)

    tests: dict[str, tuple[str, str, tuple[str, ...]]] = {}
    for tst in root.findall(".//r:rpminfo_test", ns):
        tid = tst.attrib.get("id", "")
        obj_ref_el = tst.find("r:object", ns)
        st_ref_el = tst.find("r:state", ns)
        if not tid or obj_ref_el is None or st_ref_el is None:
            continue
        pkg_name = objects.get(obj_ref_el.attrib.get("object_ref", ""))
        st_info = states.get(st_ref_el.attrib.get("state_ref", ""))
        if pkg_name and st_info:
            tests[tid] = (pkg_name, st_info[0], st_info[1])

    advisories: dict[str, OvalAdvisoryFix] = {}
    for defn in root.findall(".//d:definition", ns):
        title = defn.findtext("d:metadata/d:title", default="", namespaces=ns).strip()
        m_alsa = ALSA_ID_RE.search(title)
        if not m_alsa:
            continue
        alsa_id = m_alsa.group(0)

        matched_fixes: list[tuple[str, str, tuple[str, ...]]] = []
        for crit in defn.findall(".//d:criterion", ns):
            if crit.attrib.get("negate", "false").strip().lower() == "true":
                continue
            tref = crit.attrib.get("test_ref", "")
            info = tests.get(tref)
            if not info:
                continue
            pkg_name, evr_val, arches = info
            if pkg_name not in target_packages:
                continue
            is_mod = bool(RPM_MODULE_REL_RE.search(evr_val))
            if module_stream is None and is_mod:
                continue
            if module_stream is not None and not is_mod:
                continue
            matched_fixes.append((pkg_name, evr_val, arches))

        if not matched_fixes:
            continue

        if module_stream is not None and f"{module_stream} " not in title and f"{module_stream}:" not in title:
            # Guard against cross-stream collision (e.g. postgresql:15 vs postgresql:16)
            continue

        cves: set[str] = set()
        for ref in defn.findall("d:metadata/d:reference", ns):
            if ref.attrib.get("source") == "CVE":
                cid = ref.attrib.get("ref_id", "").strip()
                if CVE_ID_EXTRACT_RE.match(cid):
                    cves.add(cid)
        for cve_el in defn.findall(".//d:advisory/d:cve", ns):
            if cve_el.text:
                cid = cve_el.text.strip()
                if CVE_ID_EXTRACT_RE.match(cid):
                    cves.add(cid)

        existing = advisories.get(alsa_id)
        if existing is not None:
            merged_cves = tuple(sorted(set(existing.cves) | cves))
            merged_fixes = tuple(sorted(set(existing.package_fixes) | set(matched_fixes)))
            advisories[alsa_id] = OvalAdvisoryFix(
                alsa_id=alsa_id,
                cves=merged_cves,
                package_fixes=merged_fixes,
            )
        else:
            advisories[alsa_id] = OvalAdvisoryFix(
                alsa_id=alsa_id,
                cves=tuple(sorted(cves)),
                package_fixes=tuple(sorted(set(matched_fixes))),
            )

    return advisories
