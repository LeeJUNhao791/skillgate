"""Gate 3: Cross-host skill compatibility check (Claude Code, Codex, Gemini CLI, Cursor)."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any

from .common import (
    MAX_TEXT_BYTES,
    PackageTree,
    bounded_read_bytes,
    decode_utf8_text,
    make_finding,
    make_not_checked,
)
from .pack_gate import MarkdownDocument


SUPPORTED_HOSTS = ("claude", "codex", "gemini", "cursor")
MAX_SLUG_LENGTH = 64
MAX_DESCRIPTION_LENGTH = 1024
MAX_SKILL_MD_LINES = 1000

_SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
_URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")

SCOPE = (
    "Static cross-host convention checks for Claude Code, Codex, Gemini CLI, and Cursor: "
    "lowercase hyphenated folder/name slug alignment, description budget, <=1000-line SKILL.md "
    "progressive-disclosure warning, and POSIX forward-slash Markdown links."
)


@dataclass
class HostResult:
    """Outputs of Gate 3 cross-host compatibility checks."""

    status: str
    requested_host: str
    hosts_evaluated: list[str]
    folder_name: str
    skill_name: str
    skill_md_lines: int
    findings: list[dict[str, Any]]
    not_checked: list[dict[str, Any]]


def _check_cursor_mdc_files(tree: PackageTree, findings: list[dict[str, Any]]) -> None:
    for pkg_file in tree.files:
        if pkg_file.path.suffix.lower() != ".mdc":
            continue
        raw = bounded_read_bytes(pkg_file.path, MAX_TEXT_BYTES, pkg_file.rel_posix)
        try:
            text, _ = decode_utf8_text(raw)
        except UnicodeDecodeError:
            findings.append(
                make_finding(
                    "host",
                    "error",
                    "CURSOR_MDC_INVALID",
                    pkg_file.rel_posix,
                    1,
                    detail="Cursor .mdc rule file must be valid UTF-8.",
                )
            )
            continue
        lines = text.splitlines()
        if not lines or lines[0] != "---" or "---" not in lines[1:]:
            findings.append(
                make_finding(
                    "host",
                    "warning",
                    "CURSOR_MDC_FRONTMATTER",
                    pkg_file.rel_posix,
                    1,
                    detail="Cursor .mdc file should declare --- frontmatter with description/globs.",
                )
            )


def run_host_gate(
    tree: PackageTree,
    markdown_docs: dict[str, MarkdownDocument],
    metadata: dict[str, str],
    *,
    host: str = "all",
) -> HostResult:
    """Execute Gate 3 compatibility checks for one or all supported agent hosts."""
    if host != "all" and host not in SUPPORTED_HOSTS:
        raise ValueError(f"Unsupported host target: {host}")

    hosts_evaluated = list(SUPPORTED_HOSTS) if host == "all" else [host]
    findings: list[dict[str, Any]] = []
    not_checked: list[dict[str, Any]] = []

    skill_doc = markdown_docs.get("SKILL.md")
    skill_md_lines = len(skill_doc.lines) if skill_doc is not None else 0
    folder_name = tree.target_name
    skill_name = metadata.get("name", "")
    description = metadata.get("description", "")

    if skill_name:
        if len(skill_name) > MAX_SLUG_LENGTH or not _SLUG_RE.fullmatch(skill_name):
            findings.append(
                make_finding(
                    "host",
                    "error",
                    "INVALID_SKILL_SLUG",
                    "SKILL.md",
                    1,
                    skill_name,
                    "Skill name must be a 1-64 char lowercase hyphenated slug (^[a-z0-9]+(?:-[a-z0-9]+)*$).",
                )
            )
        if skill_name != folder_name:
            findings.append(
                make_finding(
                    "host",
                    "error",
                    "HOST_NAME_MISMATCH",
                    "SKILL.md",
                    1,
                    skill_name,
                    f"SKILL.md name '{skill_name}' does not match folder name '{folder_name}'.",
                )
            )

    if len(folder_name) > MAX_SLUG_LENGTH or not _SLUG_RE.fullmatch(folder_name):
        findings.append(
            make_finding(
                "host",
                "error",
                "INVALID_FOLDER_SLUG",
                ".",
                0,
                folder_name,
                "Skill directory name must be a 1-64 char lowercase hyphenated slug.",
            )
        )

    if description and len(description) > MAX_DESCRIPTION_LENGTH:
        findings.append(
            make_finding(
                "host",
                "warning",
                "DESCRIPTION_TOO_LONG",
                "SKILL.md",
                1,
                f"{len(description)} chars",
                f"Skill description exceeds {MAX_DESCRIPTION_LENGTH} chars; hosts may truncate trigger metadata.",
            )
        )

    if skill_md_lines > MAX_SKILL_MD_LINES:
        findings.append(
            make_finding(
                "host",
                "warning",
                "SKILL_MD_BLOAT",
                "SKILL.md",
                MAX_SKILL_MD_LINES + 1,
                f"{skill_md_lines} lines",
                f"SKILL.md has {skill_md_lines} lines (>{MAX_SKILL_MD_LINES}); split detail into references/*.md.",
            )
        )

    for source in sorted(markdown_docs):
        doc = markdown_docs[source]
        for line_num, raw_target in doc.raw_targets:
            cleaned = raw_target.removeprefix("<").removesuffix(">")
            if cleaned.startswith("#") or _URI_SCHEME_RE.match(cleaned):
                continue
            if "\\" in cleaned:
                findings.append(
                    make_finding(
                        "host",
                        "error",
                        "NON_POSIX_LINK_PATH",
                        source,
                        line_num,
                        raw_target,
                        "Use POSIX forward slashes (/) in Markdown links and inline paths.",
                    )
                )

    if "cursor" in hosts_evaluated:
        _check_cursor_mdc_files(tree, findings)

    not_checked.append(
        make_not_checked(
            "host",
            "HOST_RUNTIME_LOAD_NOT_TESTED",
            ".",
            detail="Static convention check only; host IDE/CLI runtime discovery is not invoked.",
        )
    )

    has_error = any(item["severity"] == "error" for item in findings)
    has_warning = any(item["severity"] == "warning" for item in findings)
    if has_error:
        status = "fail"
    elif has_warning:
        status = "warn"
    else:
        status = "pass"

    return HostResult(
        status=status,
        requested_host=host,
        hosts_evaluated=hosts_evaluated,
        folder_name=folder_name,
        skill_name=skill_name,
        skill_md_lines=skill_md_lines,
        findings=findings,
        not_checked=not_checked,
    )
