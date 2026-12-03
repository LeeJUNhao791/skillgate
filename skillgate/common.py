"""Shared helpers, bounded I/O, package tree walking, and Markdown extraction."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Any


MAX_TEXT_BYTES = 2 * 1024 * 1024
MAX_HASH_BYTES = 16 * 1024 * 1024
MAX_JSON_BYTES = 1024 * 1024
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_EXPANDED_BYTES = 128 * 1024 * 1024

LINK_RE = re.compile(r'!?\[[^\]\n]*\]\((<[^>\n]*>|[^()\s]+)(?:\s+"[^"\n]*")?\)')
DEFINITION_RE = re.compile(r'^\s{0,3}\[[^\]]+\]:\s*(<[^>]+>|\S+)(?:\s+"[^"]*")?\s*$')
INLINE_RE = re.compile(r'(?<!`)`([^`\n]+)`(?!`)')
FENCE_RE = re.compile(r'^\s{0,3}(`{3,}|~{3,})')
SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(ghp_[A-Za-z0-9]{8,}"
    r"|github_pat_[A-Za-z0-9_]{8,}"
    r"|sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{10,}"
    r"|AKIA[0-9A-Z]{8,}"
    r"|AIza[0-9A-Za-z_-]{8,})"
)

INLINE_PATH_PREFIXES = (
    "./",
    "../",
    "scripts/",
    "references/",
    "assets/",
    ".\\",
    "..\\",
    "scripts\\",
    "references\\",
    "assets\\",
)


class InputError(Exception):
    """Invalid invocation, unreadable input, or output collision (exit code 2)."""

    def __init__(self, code: str, message: str, location: str = ".") -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.location = location


@dataclass(frozen=True)
class PackageFile:
    """Regular file inside an audited skill directory."""

    rel_posix: str
    path: Path
    size: int


@dataclass
class PackageTree:
    """Validated file inventory and boundary findings for one skill directory."""

    root: Path
    target_name: str
    files: list[PackageFile] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    not_checked: list[dict[str, Any]] = field(default_factory=list)
    package_sha256: str = ""


def make_finding(
    gate: str,
    severity: str,
    code: str,
    source: str = "",
    line: int = 0,
    target: str = "",
    detail: str = "",
) -> dict[str, Any]:
    """Build a normalized finding record."""
    return {
        "gate": gate,
        "severity": severity,
        "code": code,
        "source": source,
        "line": line,
        "target": target,
        "detail": detail,
    }


def redact_secret_token(value: str) -> str:
    """Mask the tail of a detected credential token while preserving its prefix."""
    for prefix in ("github_pat_", "ghp_", "sk-proj-", "sk-ant-", "sk-live-", "sk-test-", "sk-", "AKIA", "AIza"):
        if value.startswith(prefix):
            return f"{prefix}****"
    return "****"


def redact_secrets_in_text(text: str) -> str:
    """Redact any matching secret tokens embedded in a string."""
    return SECRET_RE.sub(lambda match: redact_secret_token(match.group(1)), text)


def make_not_checked(
    gate: str,
    code: str,
    source: str = "",
    line: int = 0,
    target: str = "",
    detail: str = "",
) -> dict[str, Any]:
    """Build a normalized not_checked record."""
    return {
        "gate": gate,
        "code": code,
        "source": source,
        "line": line,
        "target": target,
        "detail": detail,
    }


def is_reparse_or_symlink(path: Path) -> bool:
    """Return True if path is a POSIX symlink or Windows reparse point/junction."""
    try:
        info = path.lstat()
    except OSError:
        return path.is_symlink()
    reparse = bool(
        os.name == "nt"
        and getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )
    return path.is_symlink() or stat.S_ISLNK(info.st_mode) or reparse


def no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """JSON object_pairs_hook that rejects duplicate keys at every nesting level."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def parse_strict_json(raw: bytes) -> Any:
    """Decode UTF-8 (without BOM preference via utf-8) and reject duplicate keys."""
    if raw.startswith(b"\xef\xbb\xbf"):
        raise ValueError("JSON must be UTF-8 without BOM")
    text = raw.decode("utf-8")
    return json.loads(text, object_pairs_hook=no_duplicate_keys)


def bounded_read_bytes(path: Path, limit: int, label: str) -> bytes:
    """Read at most `limit` bytes from a regular file."""
    try:
        if is_reparse_or_symlink(path):
            raise InputError("E_IO", f"Refusing symlink/reparse file: {label}", label)
        if not path.is_file():
            raise InputError("E_IO", f"Expected regular file: {label}", label)
        with path.open("rb") as stream:
            data = stream.read(limit + 1)
    except InputError:
        raise
    except OSError as exc:
        raise InputError("E_IO", f"Cannot read {label}: {exc}", label) from exc
    if len(data) > limit:
        raise InputError("E_IO", f"File exceeds {limit} bytes limit: {label}", label)
    return data


def decode_utf8_text(raw: bytes) -> tuple[str, bool]:
    """Decode UTF-8 bytes and strip only an optional leading byte-0 BOM."""
    text = raw.decode("utf-8")
    had_bom = text.startswith("\ufeff")
    return (text[1:] if had_bom else text), had_bom


def hash_regular_file(path: Path, limit: int = MAX_HASH_BYTES) -> str:
    """Compute SHA-256 of a regular file up to `limit` bytes."""
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as stream:
        while chunk := stream.read(65536):
            total += len(chunk)
            if total > limit:
                raise ValueError(f"File exceeds {limit} bytes hash cap")
            digest.update(chunk)
    return digest.hexdigest()


def scan_package_tree(target_dir: Path) -> PackageTree:
    """Inspect skill root, validate boundary safety, and compute deterministic package SHA-256."""
    raw_path = Path(target_dir)
    if not raw_path.exists():
        raise InputError("E_INPUT_INVALID", "Target skill directory does not exist.", ".")
    if is_reparse_or_symlink(raw_path):
        raise InputError("E_INPUT_INVALID", "Target skill directory must not be a symlink or junction.", ".")
    if not raw_path.is_dir():
        raise InputError("E_INPUT_INVALID", "Target path must be a directory.", ".")

    try:
        root = raw_path.resolve()
        has_exact_skill_md = any(child.name == "SKILL.md" for child in root.iterdir())
    except OSError as exc:
        raise InputError("E_IO", f"Cannot inspect target directory: {exc}", ".") from exc

    entry = root / "SKILL.md"
    if not has_exact_skill_md or is_reparse_or_symlink(entry) or not entry.is_file():
        raise InputError(
            "E_INPUT_INVALID",
            "Skill directory must contain a regular, non-symlink SKILL.md file.",
            "SKILL.md",
        )

    tree = PackageTree(root=root, target_name=root.name)
    walk_errors: list[str] = []

    def on_walk_error(exc: OSError) -> None:
        walk_errors.append(str(exc))

    for directory, dirs, files in os.walk(root, followlinks=False, onerror=on_walk_error):
        dirs.sort()
        files.sort()
        base = Path(directory)
        dir_set = set(dirs)
        pruned: list[str] = []

        for name in sorted(dirs + files):
            candidate = base / name
            source = candidate.relative_to(root).as_posix()
            is_dir_entry = name in dir_set

            try:
                info = candidate.lstat()
            except OSError:
                tree.findings.append(
                    make_finding("pack", "error", "READ_ERROR", source, detail="Cannot stat package entry.")
                )
                if is_dir_entry:
                    pruned.append(name)
                continue

            reparse = is_reparse_or_symlink(candidate)
            try:
                resolved = candidate.resolve()
                inside = resolved.is_relative_to(root)
            except (OSError, RuntimeError, ValueError):
                inside = False

            if not inside:
                tree.findings.append(
                    make_finding(
                        "pack",
                        "error",
                        "OUTSIDE_PACKAGE",
                        source,
                        detail="Resolved package entry escapes the skill boundary.",
                    )
                )
                if is_dir_entry:
                    pruned.append(name)
                continue

            if reparse:
                tree.not_checked.append(
                    make_not_checked(
                        "pack",
                        "SYMLINK_NOT_FOLLOWED",
                        source,
                        detail="Internal link/reparse-point entry is not traversed; copy behavior varies.",
                    )
                )
                if is_dir_entry:
                    pruned.append(name)
                continue

            mode = info.st_mode
            if is_dir_entry:
                if not stat.S_ISDIR(mode):
                    tree.findings.append(
                        make_finding(
                            "pack",
                            "error",
                            "SPECIAL_FILE",
                            source,
                            detail="Non-directory special entry encountered.",
                        )
                    )
                    pruned.append(name)
                continue

            if not stat.S_ISREG(mode):
                tree.findings.append(
                    make_finding(
                        "pack",
                        "error",
                        "SPECIAL_FILE",
                        source,
                        detail="Special files (FIFO, socket, device) are rejected.",
                    )
                )
                continue

            tree.files.append(PackageFile(rel_posix=source, path=candidate, size=info.st_size))

        if pruned:
            dirs[:] = [d for d in dirs if d not in pruned]

    if walk_errors:
        tree.findings.append(
            make_finding("pack", "error", "READ_ERROR", ".", detail="Cannot enumerate all directory entries.")
        )

    tree.files.sort(key=lambda item: item.rel_posix)
    pkg_digest = hashlib.sha256()
    for item in tree.files:
        try:
            file_hash = hash_regular_file(item.path)
        except (OSError, ValueError) as exc:
            tree.findings.append(
                make_finding("pack", "error", "READ_ERROR", item.rel_posix, detail=str(exc))
            )
            file_hash = "ERROR"
        pkg_digest.update(item.rel_posix.encode("utf-8"))
        pkg_digest.update(b"\x00")
        pkg_digest.update(str(item.size).encode("ascii"))
        pkg_digest.update(b"\x00")
        pkg_digest.update(file_hash.encode("ascii"))
        pkg_digest.update(b"\n")
    tree.package_sha256 = pkg_digest.hexdigest()
    return tree


def iter_markdown_references(
    lines: list[str],
    start: int = 0,
) -> tuple[list[tuple[str, int, str, bool]], list[tuple[str, int, str, str]]]:
    """Extract candidate links/inline paths and unsupported-syntax notes outside fenced code.

    Returns:
        refs: list of `(kind, line_num, raw_target, resolve_from_root)`
              kind in {"inline_path", "definition", "link"}
        notes: list of `(code, line_num, target, detail)`
    """
    refs: list[tuple[str, int, str, bool]] = []
    notes: list[tuple[str, int, str, str]] = []
    fence: str | None = None

    for index in range(start, len(lines)):
        text = lines[index]
        line_num = index + 1
        marker = FENCE_RE.match(text)
        if marker:
            token = marker.group(1)
            if fence is None:
                fence = token
                notes.append(
                    ("FENCED_CODE", line_num, "", "Code blocks are not interpreted as Markdown links.")
                )
            elif token[0] == fence[0] and len(token) >= len(fence):
                fence = None
            continue
        if fence is not None:
            continue

        for match in INLINE_RE.finditer(text):
            value = match.group(1)
            if value.startswith(INLINE_PATH_PREFIXES) and not re.search(r"\s", value):
                refs.append(("inline_path", line_num, value, True))
            else:
                notes.append(
                    (
                        "INLINE_CODE",
                        line_num,
                        value,
                        "Only path-only inline code with documented prefixes is checked.",
                    )
                )

        prose = INLINE_RE.sub("", text)
        definition = DEFINITION_RE.fullmatch(prose)
        if definition:
            refs.append(("definition", line_num, definition.group(1), False))
            continue

        for match in LINK_RE.finditer(prose):
            refs.append(("link", line_num, match.group(1), False))

        remainder = LINK_RE.sub("", prose)
        if "](" in remainder or re.match(r"^\s*\[[^\]]+\]:", remainder):
            notes.append(
                ("MARKDOWN_SYNTAX", line_num, "", "Destination is outside the supported Markdown subset.")
            )

    return refs, notes
