"""Gate 1: Standalone skill portability checker (frontmatter, links, boundaries)."""

from __future__ import annotations

from dataclasses import dataclass, field
import html
from pathlib import Path, PureWindowsPath
import re
from typing import Any
from urllib.parse import unquote

from .common import (
    MAX_TEXT_BYTES,
    InputError,
    PackageFile,
    PackageTree,
    bounded_read_bytes,
    decode_utf8_text,
    is_reparse_or_symlink,
    iter_markdown_references,
    make_finding,
    make_not_checked,
    redact_secrets_in_text,
)


SCOPE = (
    "Static package-boundary checks only; not a security certification. "
    "No referenced commands/scripts, URL fetching, or installation are performed. "
    "Full YAML, CommonMark, shell parsing and transitive script dependencies are not checked."
)

_METADATA_KEY_RE = re.compile(r"([A-Za-z][A-Za-z0-9_-]*):\s*(.*)")
_NUMBER_RE = re.compile(r"[-+]?\d+(\.\d+)?")


@dataclass
class MarkdownDocument:
    """Decoded Markdown file cached during Gate 1 for reuse by Gates 2 and 3."""

    rel_posix: str
    path: Path
    text: str
    lines: list[str]
    content_start: int = 0
    raw_targets: list[tuple[int, str]] = field(default_factory=list)


@dataclass
class PackResult:
    """Outputs of Gate 1 plus parsed metadata and Markdown cache."""

    status: str
    metadata: dict[str, str]
    checked_references: int
    findings: list[dict[str, Any]]
    not_checked: list[dict[str, Any]]
    markdown_docs: dict[str, MarkdownDocument]


def _parse_frontmatter(
    lines: list[str],
    findings: list[dict[str, Any]],
) -> tuple[dict[str, str], int]:
    """Validate flat single-line key: value YAML frontmatter without full YAML claims."""
    if not lines or lines[0] != "---" or "---" not in lines[1:]:
        findings.append(
            make_finding(
                "pack",
                "error",
                "METADATA_REQUIRED",
                "SKILL.md",
                1,
                detail="Expected frontmatter delimited by --- with name and description.",
            )
        )
        return {}, 0

    end = lines.index("---", 1)
    values: dict[str, str] = {}
    for line_num, text in enumerate(lines[1:end], 2):
        if not text.strip() or text.lstrip().startswith("#"):
            continue
        match = _METADATA_KEY_RE.fullmatch(text)
        if not match:
            findings.append(
                make_finding(
                    "pack",
                    "error",
                    "METADATA_UNSUPPORTED",
                    "SKILL.md",
                    line_num,
                    detail="Only flat single-line key: string entries are supported.",
                )
            )
            continue
        key, raw_value = match.groups()
        if key in values:
            findings.append(
                make_finding(
                    "pack",
                    "error",
                    "METADATA_INVALID",
                    "SKILL.md",
                    line_num,
                    detail=f"Duplicate metadata key: {key}",
                )
            )
        values[key] = ""
        if raw_value.startswith(('"', "'")):
            quote = raw_value[0]
            valid = (
                len(raw_value) >= 2
                and raw_value[-1] == quote
                and quote not in raw_value[1:-1]
                and "\\" not in raw_value
            )
            parsed_value = raw_value[1:-1] if valid else raw_value
        else:
            valid = not (
                raw_value.startswith(tuple("|>!&*[{?@`%"))
                or ": " in raw_value
                or " #" in raw_value
                or "\\" in raw_value
                or raw_value.lower() in {"null", "~", "true", "false"}
                or _NUMBER_RE.fullmatch(raw_value)
            )
            parsed_value = raw_value

        if not valid:
            findings.append(
                make_finding(
                    "pack",
                    "error",
                    "METADATA_UNSUPPORTED",
                    "SKILL.md",
                    line_num,
                    detail="Use a plain string or simple quotes; advanced YAML is unsupported.",
                )
            )
        else:
            values[key] = parsed_value.strip()

    for required in ("name", "description"):
        if not values.get(required):
            findings.append(
                make_finding(
                    "pack",
                    "error",
                    "METADATA_REQUIRED",
                    "SKILL.md",
                    1,
                    detail=f"Required nonempty string: {required}",
                )
            )

    return values, end + 1


def _check_reference(
    raw: str,
    source: str,
    line_num: int,
    base: Path,
    root: Path,
    findings: list[dict[str, Any]],
    not_checked: list[dict[str, Any]],
) -> int:
    """Validate one local link or inline path reference; return 1 if checked locally else 0."""
    target = html.unescape(raw.removeprefix("<").removesuffix(">"))
    if target.startswith("#"):
        not_checked.append(
            make_not_checked("pack", "ANCHOR_ONLY", source, line_num, raw, "Heading anchors are not validated.")
        )
        return 0

    if PureWindowsPath(target).drive or target.startswith(("/", "\\")):
        findings.append(
            make_finding(
                "pack",
                "error",
                "ABSOLUTE_PATH",
                source,
                line_num,
                raw,
                "Absolute paths cannot travel with a single skill directory.",
            )
        )
        return 0

    if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", target):
        not_checked.append(
            make_not_checked("pack", "REMOTE_LINK", source, line_num, raw, "URI destinations are not fetched.")
        )
        return 0

    target = unquote(re.split(r"[?#]", target, maxsplit=1)[0])
    if any(token in target for token in ("$", "%", "{{", "}}", "~", "*", "?")):
        not_checked.append(
            make_not_checked(
                "pack",
                "DYNAMIC_PATH",
                source,
                line_num,
                raw,
                "Variables, templates, home expansion and globs are not expanded.",
            )
        )
        return 0

    normalized = target.replace("\\", "/")
    if PureWindowsPath(normalized).drive or normalized.startswith("/"):
        findings.append(make_finding("pack", "error", "ABSOLUTE_PATH", source, line_num, raw))
        return 1

    try:
        candidate = base / normalized
        resolved = candidate.resolve()
        if not resolved.is_relative_to(root):
            findings.append(
                make_finding(
                    "pack",
                    "error",
                    "OUTSIDE_PACKAGE",
                    source,
                    line_num,
                    raw,
                    "Resolved target escapes the copied skill boundary.",
                )
            )
        elif is_reparse_or_symlink(candidate):
            findings.append(
                make_finding(
                    "pack",
                    "error",
                    "SYMLINK_TARGET",
                    source,
                    line_num,
                    raw,
                    "Referenced path traverses a symlink or reparse point.",
                )
            )
        elif not resolved.exists():
            findings.append(
                make_finding(
                    "pack",
                    "error",
                    "MISSING_FILE",
                    source,
                    line_num,
                    raw,
                    "Referenced file does not exist inside this skill.",
                )
            )
        elif not resolved.is_file():
            findings.append(
                make_finding(
                    "pack",
                    "error",
                    "NOT_FILE",
                    source,
                    line_num,
                    raw,
                    "Referenced target is not a regular file.",
                )
            )
    except (OSError, ValueError, RuntimeError):
        findings.append(
            make_finding(
                "pack",
                "error",
                "READ_ERROR",
                source,
                line_num,
                raw,
                "Could not resolve or inspect the referenced path.",
            )
        )
    return 1


def run_pack_gate(tree: PackageTree) -> PackResult:
    """Execute Gate 1 portability checks over the scanned PackageTree."""
    findings = list(tree.findings)
    not_checked = list(tree.not_checked)
    metadata: dict[str, str] = {}
    checked_references = 0
    markdown_docs: dict[str, MarkdownDocument] = {}

    md_files: list[PackageFile] = [f for f in tree.files if f.rel_posix.lower().endswith(".md")]
    for pkg_file in md_files:
        raw_bytes = bounded_read_bytes(pkg_file.path, MAX_TEXT_BYTES, pkg_file.rel_posix)
        try:
            text, _ = decode_utf8_text(raw_bytes)
        except UnicodeDecodeError as exc:
            raise InputError(
                "E_READ_ERROR",
                f"Markdown file is not valid UTF-8: {pkg_file.rel_posix}",
                pkg_file.rel_posix,
            ) from exc

        lines = text.splitlines()
        start = 0
        if pkg_file.rel_posix == "SKILL.md":
            metadata, start = _parse_frontmatter(lines, findings)

        refs, notes = iter_markdown_references(lines, start=start)
        for code, line_num, target, detail in notes:
            safe_target = redact_secrets_in_text(target) if target else target
            not_checked.append(make_not_checked("pack", code, pkg_file.rel_posix, line_num, safe_target, detail))

        raw_targets: list[tuple[int, str]] = []
        base = pkg_file.path.parent
        for _kind, line_num, raw_target, from_root in refs:
            raw_targets.append((line_num, raw_target))
            ref_base = tree.root if from_root else base
            checked_references += _check_reference(
                raw_target,
                pkg_file.rel_posix,
                line_num,
                ref_base,
                tree.root,
                findings,
                not_checked,
            )

        markdown_docs[pkg_file.rel_posix] = MarkdownDocument(
            rel_posix=pkg_file.rel_posix,
            path=pkg_file.path,
            text=text,
            lines=lines,
            content_start=start,
            raw_targets=raw_targets,
        )

    has_error = any(item["severity"] == "error" for item in findings)
    return PackResult(
        status="fail" if has_error else "pass",
        metadata=metadata,
        checked_references=checked_references,
        findings=findings,
        not_checked=not_checked,
        markdown_docs=markdown_docs,
    )
