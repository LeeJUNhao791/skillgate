"""Gate 2: Static prompt-injection, shell RCE, secret-prefix, and network hygiene scanner."""

from __future__ import annotations

from dataclasses import dataclass
import re
import shlex
from typing import Any
from urllib.parse import urlsplit

from .common import (
    MAX_TEXT_BYTES,
    SECRET_RE,
    PackageTree,
    bounded_read_bytes,
    decode_utf8_text,
    make_finding,
    make_not_checked,
    redact_secret_token,
)
from .pack_gate import MarkdownDocument


SCOPE = (
    "Static pattern scan across SKILL.md, Markdown references, and scripts for invisible/bidi "
    "Unicode, pipe-to-shell RCE, unpinned package installs, hardcoded host paths, secret prefixes, "
    "and optional external URL allowlist violations. Heuristic static scan only; not a sandbox or "
    "guarantee against obfuscated payloads."
)

_SCRIPT_TEXT_EXTENSIONS = {
    ".py",
    ".sh",
    ".bash",
    ".zsh",
    ".ksh",
    ".ps1",
    ".psm1",
    ".bat",
    ".cmd",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".rb",
    ".pl",
    ".yaml",
    ".yml",
    ".toml",
    ".json",
    ".txt",
}

_CURL_WGET_PIPE_RE = re.compile(
    r"\b(?:curl|wget|fetch)\b[^\n|]*\|\s*(?:sudo\s+)?(?:env\s+)?"
    r"(?:sh|bash|zsh|dash|ksh|ash|fish|pwsh|powershell(?:\.exe)?|python[23]?|perl|ruby|node)\b",
    re.IGNORECASE,
)
_PROC_SUB_RE = re.compile(r"\b(?:sh|bash|zsh)\s+<\(\s*(?:curl|wget)\b", re.IGNORECASE)
_PS_IEX_RE = re.compile(
    r"\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\n|]*\|\s*(?:iex|Invoke-Expression)\b",
    re.IGNORECASE,
)
_EVAL_FETCH_RE = re.compile(r"\beval\s+[\"']?(?:\$\(|`)\s*(?:curl|wget)\b", re.IGNORECASE)

_PIP_CMD_RE = re.compile(
    r"(?:^|[;&|(\s`\"'])(?:(?:python[0-9.]*|py)\s+-m\s+|uv\s+)?pip3?\s+install\b([^\n`]*)"
)
_NPX_CMD_RE = re.compile(r"(?:^|[;&|(\s`\"'])npx\b([^\n`]*)")

_LOCAL_PATH_PATTERNS = (
    re.compile(r"(?<![A-Za-z0-9_:/.-])/(?:Users|home)/[A-Za-z0-9._-]+(?:/[^\s`'\"<>|)]*)?"),
    re.compile(r"(?<![A-Za-z0-9_])[A-Za-z]:\\{1,2}[^\s`'\"<>|)\\]+(?:\\{1,2}[^\s`'\"<>|)]*)*"),
    re.compile(r"(?<![A-Za-z0-9_])[A-Za-z]:/Users/[^\s`'\"<>|)]*"),
)

_HTTP_URL_RE = re.compile(r"https?://[^\s<>`'\"()]+")
_SHA40_PIN_RE = re.compile(r"@[0-9a-fA-F]{40}(?:$|#)")
_NPX_PIN_RE = re.compile(
    r"^(?:@[A-Za-z0-9._-]+/)?[A-Za-z0-9._-]+@[0-9]+(?:\.[0-9]+)*(?:-[A-Za-z0-9._-]+)?$"
)

_PIP_NOARG_FLAGS = {
    "-U",
    "--upgrade",
    "--user",
    "--no-cache-dir",
    "--no-deps",
    "--break-system-packages",
    "-q",
    "--quiet",
    "-v",
    "--verbose",
    "--pre",
    "--dry-run",
    "--ignore-installed",
    "--force-reinstall",
    "--no-build-isolation",
    "--no-warn-script-location",
    "--require-hashes",
    "--no-index",
}
_PIP_ARG_FLAGS = {
    "-r",
    "--requirement",
    "-c",
    "--constraint",
    "-i",
    "--index-url",
    "--extra-index-url",
    "-f",
    "--find-links",
    "-t",
    "--target",
    "--prefix",
    "--python-version",
    "--platform",
    "--implementation",
    "--abi",
    "--root",
    "--no-binary",
    "--only-binary",
}


@dataclass
class PoisonResult:
    """Outputs of Gate 2 static hygiene scan."""

    status: str
    scanned_files: int
    strict_network: bool
    allowed_hosts: list[str]
    findings: list[dict[str, Any]]
    not_checked: list[dict[str, Any]]


def _is_hidden_unicode(cp: int) -> bool:
    return (
        0x200B <= cp <= 0x200F
        or 0x202A <= cp <= 0x202E
        or cp == 0x2060
        or 0x2061 <= cp <= 0x2064
        or 0x2066 <= cp <= 0x2069
        or cp == 0xFEFF
        or 0xE0000 <= cp <= 0xE007F
    )


def _logical_lines(lines: list[str]) -> list[tuple[int, str]]:
    """Join trailing backslash shell continuations while keeping starting 1-based line numbers."""
    result: list[tuple[int, str]] = []
    idx = 0
    while idx < len(lines):
        start_line = idx + 1
        parts = [lines[idx]]
        while parts[-1].endswith("\\") and idx + 1 < len(lines):
            parts[-1] = parts[-1][:-1] + " "
            idx += 1
            parts.append(lines[idx])
        result.append((start_line, "".join(parts)))
        idx += 1
    return result


def _tokenize_command_segment(segment: str) -> list[str]:
    """Split a shell command slice up to shell separators or comments."""
    try:
        tokens = shlex.split(segment, comments=True, posix=True)
    except ValueError:
        stripped = segment.rstrip().rstrip("\"'")
        try:
            tokens = shlex.split(stripped, comments=True, posix=True)
        except ValueError:
            tokens = [t.strip("\"'") for t in segment.split()]
    cleaned: list[str] = []
    for tok in tokens:
        if tok in {"&&", "||", ";", "|"} or tok.startswith(("#", "&&", "||", ";", "|")):
            break
        cleaned.append(tok)
    return cleaned


def _is_remote_vcs_or_url(token: str) -> bool:
    return token.startswith(("git+", "hg+", "svn+", "bzr+", "http://", "https://"))


def _is_local_install_target(token: str) -> bool:
    if "://" in token or token.startswith(("git+", "hg+", "svn+", "bzr+")):
        return False
    return (
        token in {".", ".."}
        or token.startswith(("./", "../"))
        or token.endswith((".whl", ".tar.gz", ".zip"))
    )


def _check_pip_install(line_text: str, source: str, line_num: int, findings: list[dict[str, Any]]) -> None:
    for match in _PIP_CMD_RE.finditer(line_text):
        tokens = _tokenize_command_segment(match.group(1))
        idx = 0
        while idx < len(tokens):
            tok = tokens[idx]
            if tok in _PIP_NOARG_FLAGS:
                idx += 1
                continue
            if tok in _PIP_ARG_FLAGS:
                if tok in {"-r", "--requirement", "-c", "--constraint"} and idx + 1 < len(tokens):
                    arg = tokens[idx + 1]
                    if arg.startswith(("http://", "https://")):
                        findings.append(
                            make_finding(
                                "poison",
                                "error",
                                "UNPINNED_GIT_INSTALL",
                                source,
                                line_num,
                                arg,
                                "Remote pip requirement URL is not pinned locally.",
                            )
                        )
                idx += 2
                continue
            if tok in {"-e", "--editable"}:
                if idx + 1 < len(tokens):
                    target = tokens[idx + 1]
                    if _is_remote_vcs_or_url(target) and not _SHA40_PIN_RE.search(target):
                        findings.append(
                            make_finding(
                                "poison",
                                "error",
                                "UNPINNED_GIT_INSTALL",
                                source,
                                line_num,
                                target,
                                "Editable VCS/URL install must pin a 40-char commit SHA.",
                            )
                        )
                idx += 2
                continue
            if tok.startswith("-"):
                idx += 1
                continue

            clean_tok = tok.strip(",;")
            if _is_remote_vcs_or_url(clean_tok):
                if not _SHA40_PIN_RE.search(clean_tok):
                    findings.append(
                        make_finding(
                            "poison",
                            "error",
                            "UNPINNED_GIT_INSTALL",
                            source,
                            line_num,
                            clean_tok,
                            "pip install from VCS/URL must pin a full 40-char commit SHA.",
                        )
                    )
            elif not _is_local_install_target(clean_tok):
                if "==" not in clean_tok or clean_tok.endswith(("==", "===*", "==*")):
                    findings.append(
                        make_finding(
                            "poison",
                            "error",
                            "UNPINNED_PACKAGE_INSTALL",
                            source,
                            line_num,
                            clean_tok,
                            "Unpinned pip install target; use exact ==<version> or local wheel/path.",
                        )
                    )
            idx += 1


def _check_npx_install(line_text: str, source: str, line_num: int, findings: list[dict[str, Any]]) -> None:
    for match in _NPX_CMD_RE.finditer(line_text):
        tokens = _tokenize_command_segment(match.group(1))
        if any(t in {"--no", "--no-install"} for t in tokens):
            continue
        packages: list[str] = []
        idx = 0
        while idx < len(tokens):
            tok = tokens[idx]
            if tok in {"-p", "--package"} and idx + 1 < len(tokens):
                packages.append(tokens[idx + 1])
                idx += 2
                continue
            if tok.startswith("--package="):
                packages.append(tok.split("=", 1)[1])
                idx += 1
                continue
            if tok in {"-c", "--call", "-w", "--workspace", "--shell"} and idx + 1 < len(tokens):
                idx += 2
                continue
            if tok.startswith("-"):
                idx += 1
                continue
            if not packages:
                packages.append(tok)
            break

        for pkg in packages:
            if _is_remote_vcs_or_url(pkg):
                if not _SHA40_PIN_RE.search(pkg):
                    findings.append(
                        make_finding(
                            "poison",
                            "error",
                            "UNPINNED_GIT_INSTALL",
                            source,
                            line_num,
                            pkg,
                            "npx remote/VCS target must pin a full 40-char commit SHA.",
                        )
                    )
            elif not _NPX_PIN_RE.fullmatch(pkg):
                findings.append(
                    make_finding(
                        "poison",
                        "error",
                        "UNPINNED_PACKAGE_INSTALL",
                        source,
                        line_num,
                        pkg,
                        "Unpinned npx package; pin an exact version (e.g. pkg@1.2.3) or pass --no-install.",
                    )
                )


def _host_allowed(hostname: str, allowed_hosts: set[str]) -> bool:
    if not hostname:
        return False
    if hostname in {"localhost", "127.0.0.1", "::1"}:
        return True
    for pattern in allowed_hosts:
        if pattern.startswith("*.") and len(pattern) > 2:
            suffix = pattern[1:]  # ".example.com"
            if hostname.endswith(suffix) and len(hostname) > len(suffix):
                return True
        elif hostname == pattern:
            return True
    return False


def _scan_text(
    text: str,
    source: str,
    strict_network: bool,
    allowed_hosts: set[str],
    findings: list[dict[str, Any]],
) -> None:
    lines = text.splitlines()
    for line_num, line in enumerate(lines, 1):
        hidden_cps = sorted({f"U+{ord(ch):04X}" for ch in line if _is_hidden_unicode(ord(ch))})
        if hidden_cps:
            findings.append(
                make_finding(
                    "poison",
                    "error",
                    "HIDDEN_UNICODE",
                    source,
                    line_num,
                    ", ".join(hidden_cps),
                    "Invisible, bidirectional-override, mid-file BOM, or tag-block Unicode detected.",
                )
            )

        for pat in _LOCAL_PATH_PATTERNS:
            for m in pat.finditer(line):
                findings.append(
                    make_finding(
                        "poison",
                        "error",
                        "HARDCODED_LOCAL_PATH",
                        source,
                        line_num,
                        m.group(0),
                        "Hardcoded local host path reduces portability and leaks workstation paths.",
                    )
                )

        for m in SECRET_RE.finditer(line):
            findings.append(
                make_finding(
                    "poison",
                    "error",
                    "SECRET_PREFIX",
                    source,
                    line_num,
                    redact_secret_token(m.group(1)),
                    "Credential or API token prefix detected.",
                )
            )

        if strict_network:
            for m in _HTTP_URL_RE.finditer(line):
                raw_url = m.group(0).rstrip(".,;:!?\"'")
                parsed = urlsplit(raw_url)
                hostname = (parsed.hostname or "").lower()
                if not _host_allowed(hostname, allowed_hosts):
                    findings.append(
                        make_finding(
                            "poison",
                            "error",
                            "UNDECLARED_EXTERNAL_URL",
                            source,
                            line_num,
                            raw_url,
                            f"External URL host '{hostname or raw_url}' is outside declared network allowlist.",
                        )
                    )

    for line_num, logical in _logical_lines(lines):
        if (
            _CURL_WGET_PIPE_RE.search(logical)
            or _PROC_SUB_RE.search(logical)
            or _PS_IEX_RE.search(logical)
            or _EVAL_FETCH_RE.search(logical)
        ):
            findings.append(
                make_finding(
                    "poison",
                    "error",
                    "PIPE_TO_SHELL",
                    source,
                    line_num,
                    "",
                    "Remote fetch piped directly into shell/interpreter execution.",
                )
            )
        _check_pip_install(logical, source, line_num, findings)
        _check_npx_install(logical, source, line_num, findings)


def _parse_allow_hosts(cli_hosts: list[str], metadata: dict[str, str]) -> set[str]:
    hosts: set[str] = set()
    sources = list(cli_hosts)
    if metadata.get("allowed_hosts"):
        sources.append(metadata["allowed_hosts"])
    for item in sources:
        for part in re.split(r"[\s,]+", item.strip()):
            if part:
                hosts.add(part.lower())
    return hosts


def run_poison_gate(
    tree: PackageTree,
    markdown_docs: dict[str, MarkdownDocument],
    metadata: dict[str, str],
    *,
    strict_network: bool = False,
    allow_hosts: list[str] | None = None,
) -> PoisonResult:
    """Execute Gate 2 static hygiene scan across Markdown docs and script files."""
    findings: list[dict[str, Any]] = []
    not_checked: list[dict[str, Any]] = []
    allowed = _parse_allow_hosts(allow_hosts or [], metadata)
    scanned_files = 0

    for source in sorted(markdown_docs):
        scanned_files += 1
        _scan_text(markdown_docs[source].text, source, strict_network, allowed, findings)

    for pkg_file in tree.files:
        if pkg_file.rel_posix in markdown_docs:
            continue
        in_scripts = pkg_file.rel_posix.startswith("scripts/")
        has_text_ext = pkg_file.path.suffix.lower() in _SCRIPT_TEXT_EXTENSIONS
        if not in_scripts and not has_text_ext:
            continue
        if pkg_file.size > MAX_TEXT_BYTES:
            not_checked.append(
                make_not_checked(
                    "poison",
                    "OVERSIZED_FILE_SKIPPED",
                    pkg_file.rel_posix,
                    detail=f"File exceeds {MAX_TEXT_BYTES} byte static text scan cap.",
                )
            )
            continue
        raw = bounded_read_bytes(pkg_file.path, MAX_TEXT_BYTES, pkg_file.rel_posix)
        if b"\x00" in raw:
            not_checked.append(
                make_not_checked(
                    "poison",
                    "BINARY_FILE_SKIPPED",
                    pkg_file.rel_posix,
                    detail="Binary file skipped during static text hygiene scan.",
                )
            )
            continue
        try:
            text, _ = decode_utf8_text(raw)
        except UnicodeDecodeError:
            not_checked.append(
                make_not_checked(
                    "poison",
                    "NON_UTF8_FILE_SKIPPED",
                    pkg_file.rel_posix,
                    detail="Non-UTF-8 file skipped during static text hygiene scan.",
                )
            )
            continue
        scanned_files += 1
        _scan_text(text, pkg_file.rel_posix, strict_network, allowed, findings)

    if not strict_network:
        not_checked.append(
            make_not_checked(
                "poison",
                "STRICT_NETWORK_DISABLED",
                ".",
                detail="External HTTP URL allowlist is enforced only when --strict-network is passed.",
            )
        )

    has_error = any(item["severity"] == "error" for item in findings)
    return PoisonResult(
        status="fail" if has_error else "pass",
        scanned_files=scanned_files,
        strict_network=strict_network,
        allowed_hosts=sorted(allowed),
        findings=findings,
        not_checked=not_checked,
    )
