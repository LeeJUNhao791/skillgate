"""Gate 4b: Offline release provenance manifest, checksum, and ZIP-structure verifier."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import stat
from typing import Any
from urllib.parse import urlsplit
import zipfile

from .common import (
    MAX_ARCHIVE_BYTES,
    MAX_EXPANDED_BYTES,
    MAX_JSON_BYTES,
    InputError,
    bounded_read_bytes,
    is_reparse_or_symlink,
    make_finding,
    make_not_checked,
    parse_strict_json,
)


SCOPE = (
    "Verifies manifest v1 schema, commit assertion, local artifact and test-record SHA-256 "
    "digests, and optional operator-supplied release ZIP hashes/headers offline. Supplied test "
    "records are not rerun, and matching bytes do not establish cryptographic origin provenance."
)

LIMITATIONS = [
    "Supplied test records are not rerun; commit/build linkage is an assertion.",
    "Matching bytes do not authenticate download origin or publisher identity.",
    "release_verified remains false without an independent cryptographic attestation policy.",
]

_HEX_RE = re.compile(r"[0-9a-f]+")
_UNSAFE_PART_RE = re.compile(r'[<>:"|?*\x00-\x1f]')
_WINDOWS_RESERVED = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


@dataclass
class ProvenanceResult:
    """Outputs of Gate 4b release provenance checks."""

    status: str
    release_verified: bool
    expected_commit: str = ""
    manifest_sha256: str = ""
    local_validation: dict[str, Any] = field(default_factory=lambda: {"status": "not_run"})
    test_evidence: dict[str, Any] = field(default_factory=lambda: {"status": "not_run", "records": []})
    download: dict[str, Any] = field(default_factory=lambda: {"status": "not_run"})
    error: str = ""
    findings: list[dict[str, Any]] = field(default_factory=list)
    not_checked: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "status": self.status,
            "release_verified": self.release_verified,
            "local_validation": self.local_validation,
            "test_evidence": self.test_evidence,
            "download": self.download,
            "limitations": list(LIMITATIONS),
        }
        if self.expected_commit:
            payload["expected_commit"] = self.expected_commit
        if self.manifest_sha256:
            payload["manifest_sha256"] = self.manifest_sha256
        if self.error:
            payload["error"] = self.error
        return payload


def is_valid_commit_hex(value: str) -> bool:
    return isinstance(value, str) and len(value) in (40, 64) and bool(_HEX_RE.fullmatch(value))


def _is_hex(value: Any, lengths: tuple[int, ...]) -> bool:
    return isinstance(value, str) and len(value) in lengths and bool(_HEX_RE.fullmatch(value))


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _check_fields(value: Any, required: tuple[str, ...], optional: tuple[str, ...] = ()) -> None:
    _require(isinstance(value, dict), "expected JSON object")
    keys = value.keys()
    _require(
        set(required) <= keys <= set(required) | set(optional),
        "missing or unknown fields: " + ", ".join(required),
    )


def _safe_relative_posix(value: Any) -> PurePosixPath:
    _require(
        isinstance(value, str) and bool(value) and "\\" not in value,
        "paths must use nonempty relative forward-slash names",
    )
    parts = value.split("/")
    for part in parts:
        _require(
            part not in ("", ".", "..")
            and not _UNSAFE_PART_RE.search(part)
            and not part.endswith((" ", "."))
            and part.split(".")[0].upper() not in _WINDOWS_RESERVED,
            f"unsafe relative path: {value}",
        )
    return PurePosixPath(value)


def _resolve_manifest_input(base_dir: Path, rel_value: Any) -> Path:
    rel = _safe_relative_posix(rel_value)
    raw_candidate = base_dir / rel
    _require(not is_reparse_or_symlink(raw_candidate), "input path must not be a symlink")
    resolved = raw_candidate.resolve()
    _require(resolved.is_relative_to(base_dir), "input path escapes manifest directory")
    return resolved


def _read_local_input(path: Path, limit: int, label: str) -> bytes:
    try:
        return bounded_read_bytes(path, limit, label)
    except InputError as exc:
        raise ValueError(exc.message) from exc


def _argv_valid(value: Any) -> bool:
    return (
        isinstance(value, list)
        and bool(value)
        and all(isinstance(item, str) and bool(item) and "\x00" not in item for item in value)
    )


def _validate_manifest_schema(manifest: Any, expected_commit: str) -> None:
    _check_fields(manifest, ("schema_version", "source_commit", "artifact", "test_records"), ("smoke",))
    _require(type(manifest["schema_version"]) is int and manifest["schema_version"] == 1, "schema_version must be 1")
    _require(manifest["source_commit"] == expected_commit, "source_commit does not match expected commit")

    artifact = manifest["artifact"]
    _check_fields(artifact, ("path", "sha256", "published_url"))
    _require(_is_hex(artifact["sha256"], (64,)), "invalid artifact SHA-256")
    _require(isinstance(artifact["published_url"], str), "published_url must be a string")
    url = urlsplit(artifact["published_url"])
    _require(
        url.scheme == "https"
        and bool(url.hostname)
        and not url.username
        and not url.password
        and not url.query
        and not url.fragment,
        "published_url must be public HTTPS without credentials, query, or fragment",
    )

    records = manifest["test_records"]
    _require(isinstance(records, list) and 1 <= len(records) <= 100, "1 to 100 test_records required")

    if "smoke" in manifest:
        smoke = manifest["smoke"]
        _check_fields(smoke, ("argv", "timeout_seconds"))
        _require(
            _argv_valid(smoke["argv"]) and len(smoke["argv"]) >= 2 and smoke["argv"][0] == "{python}",
            "smoke argv must start with {python} and a relative .py script",
        )
        _safe_relative_posix(smoke["argv"][1])
        _require(
            smoke["argv"][1].endswith(".py") and not smoke["argv"][1].startswith("-"),
            "smoke requires a relative .py script",
        )
        _require(
            type(smoke["timeout_seconds"]) is int and 1 <= smoke["timeout_seconds"] <= 60,
            "smoke timeout_seconds must be integer 1..60",
        )


def _inspect_zip_headers(data: bytes) -> int:
    """Validate ZIP member metadata safely without extracting any files."""
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()
        _require(0 < len(entries) <= 1000, "ZIP must contain 1 to 1000 entries")
        total = 0
        names: dict[str, bool] = {}
        for item in entries:
            raw_name = item.filename.rstrip("/") if item.is_dir() else item.filename
            path = _safe_relative_posix(raw_name)
            mode = item.external_attr >> 16
            kind = stat.S_IFMT(mode)
            _require(kind in (0, stat.S_IFREG, stat.S_IFDIR), "ZIP symlink or special file rejected")
            _require(not (item.flag_bits & 1), "encrypted ZIP rejected")
            key = str(path).casefold()
            _require(key not in names, "duplicate or case-colliding ZIP path")
            names[key] = item.is_dir()
            total += item.file_size
            _require(total <= MAX_EXPANDED_BYTES, "expanded ZIP exceeds 128 MiB")
        for key in names:
            for parent in PurePosixPath(key).parents:
                parent_str = str(parent)
                _require(parent_str not in names or names[parent_str], "ZIP file/directory collision")
        return len(entries)


def run_provenance_gate(
    manifest_path: Path | None,
    *,
    expected_commit: str | None = None,
    published_artifact: Path | None = None,
) -> ProvenanceResult:
    """Verify release manifest, checksums, test records, and optional release ZIP offline."""
    if manifest_path is None:
        return ProvenanceResult(
            status="not_run",
            release_verified=False,
            not_checked=[
                make_not_checked(
                    "provenance",
                    "PROVENANCE_NOT_REQUESTED",
                    ".",
                    detail="No --manifest supplied; release provenance check not run.",
                )
            ],
        )

    if not expected_commit or not is_valid_commit_hex(expected_commit):
        raise InputError(
            "E_ARGUMENT",
            "--expected-commit must be a 40- or 64-character lowercase hex Git commit SHA.",
            "--expected-commit",
        )

    manifest_raw = bounded_read_bytes(manifest_path, MAX_JSON_BYTES, manifest_path.name)
    resolved_manifest = manifest_path.resolve()
    try:
        manifest = parse_strict_json(manifest_raw)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise InputError("E_JSON", f"Invalid manifest JSON: {exc}", manifest_path.name) from exc

    published_raw: bytes | None = None
    if published_artifact is not None:
        published_raw = bounded_read_bytes(
            published_artifact,
            MAX_ARCHIVE_BYTES,
            published_artifact.name,
        )

    result = ProvenanceResult(
        status="failed",
        release_verified=False,
        expected_commit=expected_commit,
        manifest_sha256=_sha256(manifest_raw),
    )

    stage = "local_validation"
    try:
        _validate_manifest_schema(manifest, expected_commit)
        artifact = manifest["artifact"]
        artifact_path = _resolve_manifest_input(resolved_manifest.parent, artifact["path"])
        artifact_bytes = _read_local_input(artifact_path, MAX_ARCHIVE_BYTES, str(artifact["path"]))
        actual_sha = _sha256(artifact_bytes)
        result.local_validation.update(
            artifact_sha256=actual_sha,
            source_commit=manifest["source_commit"],
        )
        _require(actual_sha == artifact["sha256"], "local artifact SHA-256 mismatch")

        result.test_evidence["status"] = "failed"
        for index, rec in enumerate(manifest["test_records"]):
            _check_fields(rec, ("path", "sha256"))
            _require(_is_hex(rec["sha256"], (64,)), "invalid test-record SHA-256")
            rec_path = _resolve_manifest_input(resolved_manifest.parent, rec["path"])
            rec_bytes = _read_local_input(rec_path, MAX_JSON_BYTES, str(rec["path"]))
            rec_sha = _sha256(rec_bytes)
            _require(rec_sha == rec["sha256"], f"test-record SHA-256 mismatch at index {index}")
            evidence = parse_strict_json(rec_bytes)
            _check_fields(evidence, ("source_commit", "command", "exit_code"))
            _require(evidence["source_commit"] == expected_commit, f"test-record commit mismatch at index {index}")
            _require(_argv_valid(evidence["command"]), f"test command must be nonempty argv at index {index}")
            _require(type(evidence["exit_code"]) is int, f"test exit_code must be integer at index {index}")
            result.test_evidence["records"].append(
                {
                    "source_commit": evidence["source_commit"],
                    "command": evidence["command"],
                    "exit_code": evidence["exit_code"],
                    "sha256": rec_sha,
                }
            )
            _require(evidence["exit_code"] == 0, f"supplied test record {index} has nonzero exit code")

        result.test_evidence["status"] = "supplied_records_checked"
        result.local_validation["status"] = "verified"

        if published_raw is not None:
            stage = "download"
            pub_sha = _sha256(published_raw)
            result.download.update(
                artifact_sha256=pub_sha,
                declared_url=artifact["published_url"],
                origin_verified=False,
                method="operator_supplied_file",
            )
            _require(pub_sha == actual_sha, "supplied published artifact SHA-256 mismatch")
            if published_artifact is not None and published_artifact.suffix.lower() == ".zip":
                entry_count = _inspect_zip_headers(published_raw)
                result.download["zip_entries_checked"] = entry_count
            result.download["status"] = "bytes_match"
            result.status = "bytes_match"
        else:
            result.status = "verified_locally"
            result.not_checked.append(
                make_not_checked(
                    "provenance",
                    "PUBLISHED_ARTIFACT_NOT_SUPPLIED",
                    ".",
                    detail="No --published-artifact supplied; release archive bytes were not compared.",
                )
            )
    except (OSError, ValueError, zipfile.BadZipFile, UnicodeDecodeError, json.JSONDecodeError, RuntimeError) as exc:
        if stage == "download":
            result.download.update(status="failed", error=str(exc))
        else:
            result.local_validation.update(status="failed", error=str(exc))
        result.error = str(exc)
        result.status = "failed"
        result.findings.append(
            make_finding(
                "provenance",
                "error",
                "PROVENANCE_FAILED",
                resolved_manifest.name,
                0,
                stage,
                str(exc),
            )
        )

    return result
