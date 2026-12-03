"""SkillGate CLI entrypoint and gate orchestrator."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from . import __version__
from .common import InputError, is_reparse_or_symlink, scan_package_tree
from .host_gate import SUPPORTED_HOSTS, run_host_gate
from .pack_gate import run_pack_gate
from .poison_gate import run_poison_gate
from .provenance_gate import is_valid_commit_hex, run_provenance_gate
from .report import render_json, render_markdown, write_report_bundle
from .trial_gate import run_trial_gate


LIMITATIONS = [
    "Static Pack/Poison/Host checks are bounded heuristic audits, not a security sandbox or certification.",
    "Trial commands execute only when --trust-commands is explicitly passed and inherit host privileges.",
    "Provenance verification checks supplied digests/records offline; release_verified remains false without independent cryptographic attestation.",
]


class _SkillGateArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that raises InputError instead of printing plain text and exiting."""

    def error(self, message: str) -> None:  # pragma: no cover - exercised via CLI tests
        raise InputError("E_ARGUMENT", message, "cli")


def _build_parser() -> _SkillGateArgumentParser:
    parser = _SkillGateArgumentParser(
        prog="skillgate",
        description="Audit AI agent skill packages offline across portability, hygiene, cross-host, trial, and provenance gates.",
    )
    parser.add_argument("--version", action="version", version=f"skillgate {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    check_parser = subparsers.add_parser("check", help="Run enabled audit gates on a skill directory.")
    check_parser.add_argument("target_dir", help="Path to the skill directory containing SKILL.md.")
    check_parser.add_argument(
        "--host",
        choices=("all", *SUPPORTED_HOSTS),
        default="all",
        help="Target agent host convention profile (default: all).",
    )
    check_parser.add_argument(
        "--strict-network",
        action="store_true",
        help="Flag external http(s) URLs outside --allow-host or frontmatter allowed_hosts.",
    )
    check_parser.add_argument(
        "--allow-host",
        action="append",
        default=[],
        metavar="HOST",
        help="Allowed external hostname (or *.domain) when --strict-network is enabled. Repeatable.",
    )
    check_parser.add_argument(
        "--fail-on-warning",
        action="store_true",
        help="Treat warning-severity findings (such as >1000-line SKILL.md bloat) as gate failures.",
    )
    check_parser.add_argument(
        "--trial",
        metavar="CONTRACT_JSON",
        help="Optional v1 trial contract JSON path.",
    )
    check_parser.add_argument(
        "--trust-commands",
        action="store_true",
        help="Explicitly execute --trial commands inside a temporary isolated copy.",
    )
    check_parser.add_argument(
        "--manifest",
        metavar="MANIFEST_JSON",
        help="Optional release provenance manifest JSON path.",
    )
    check_parser.add_argument(
        "--expected-commit",
        metavar="SHA",
        help="Expected 40- or 64-character lowercase Git commit SHA (required with --manifest).",
    )
    check_parser.add_argument(
        "--published-artifact",
        metavar="ZIP_PATH",
        help="Optional operator-supplied release artifact to verify against manifest SHA-256.",
    )
    check_parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="json",
        help="Stdout report format (default: json).",
    )
    check_parser.add_argument(
        "--out",
        metavar="NEW_DIR",
        help="Write report.json, report.md, report.html, and skillgate-badge.svg to a new directory.",
    )
    return parser


def _validate_out_path(out_arg: str) -> Path:
    out_path = Path(out_arg)
    if out_path.exists() or is_reparse_or_symlink(out_path):
        raise InputError(
            "E_OUTPUT_EXISTS",
            "Output path already exists (including empty directories); choose a new directory.",
            out_arg,
        )
    parent = out_path.parent
    if not parent.exists() or not parent.is_dir():
        raise InputError("E_IO", "Output parent directory does not exist.", str(parent.name or "."))
    return out_path


def audit_skill(
    target_dir: str | Path,
    *,
    host: str = "all",
    strict_network: bool = False,
    allow_hosts: list[str] | None = None,
    fail_on_warning: bool = False,
    trial_path: str | Path | None = None,
    trust_commands: bool = False,
    manifest_path: str | Path | None = None,
    expected_commit: str | None = None,
    published_artifact: str | Path | None = None,
) -> tuple[dict[str, Any], int]:
    """Run all enabled gates and return `(report_dict, exit_code)`."""
    if trust_commands and trial_path is None:
        raise InputError("E_ARGUMENT", "--trust-commands requires --trial <contract.json>.", "--trust-commands")
    if manifest_path is not None and expected_commit is None:
        raise InputError("E_ARGUMENT", "--manifest requires --expected-commit <sha>.", "--expected-commit")
    if expected_commit is not None and manifest_path is None:
        raise InputError("E_ARGUMENT", "--expected-commit requires --manifest <manifest.json>.", "--manifest")
    if published_artifact is not None and manifest_path is None:
        raise InputError("E_ARGUMENT", "--published-artifact requires --manifest <manifest.json>.", "--manifest")
    if expected_commit is not None and not is_valid_commit_hex(expected_commit):
        raise InputError(
            "E_ARGUMENT",
            "--expected-commit must be 40 or 64 lowercase hexadecimal characters.",
            "--expected-commit",
        )

    tree = scan_package_tree(Path(target_dir))
    pack_res = run_pack_gate(tree)
    poison_res = run_poison_gate(
        tree,
        pack_res.markdown_docs,
        pack_res.metadata,
        strict_network=strict_network,
        allow_hosts=allow_hosts,
    )
    host_res = run_host_gate(
        tree,
        pack_res.markdown_docs,
        pack_res.metadata,
        host=host,
    )
    trial_res = run_trial_gate(
        tree,
        Path(trial_path) if trial_path is not None else None,
        trust_commands=trust_commands,
    )
    prov_res = run_provenance_gate(
        Path(manifest_path) if manifest_path is not None else None,
        expected_commit=expected_commit,
        published_artifact=Path(published_artifact) if published_artifact is not None else None,
    )

    findings = [
        *pack_res.findings,
        *poison_res.findings,
        *host_res.findings,
        *trial_res.findings,
        *prov_res.findings,
    ]
    if any(item["code"] == "READ_ERROR" for item in findings):
        first_err = next(item for item in findings if item["code"] == "READ_ERROR")
        raise InputError("E_READ_ERROR", first_err["detail"], first_err["source"] or ".")

    not_checked = [
        *pack_res.not_checked,
        *poison_res.not_checked,
        *host_res.not_checked,
        *trial_res.not_checked,
        *prov_res.not_checked,
    ]

    findings.sort(
        key=lambda item: (
            item["gate"],
            item["severity"],
            item["source"],
            item["line"],
            item["code"],
            item["target"],
            item["detail"],
        )
    )
    not_checked.sort(
        key=lambda item: (
            item["gate"],
            item["source"],
            item["line"],
            item["code"],
            item["target"],
            item["detail"],
        )
    )

    error_count = sum(1 for item in findings if item["severity"] == "error")
    warning_count = sum(1 for item in findings if item["severity"] == "warning")
    failed = (
        error_count > 0
        or (fail_on_warning and warning_count > 0)
        or trial_res.status == "failed"
        or prov_res.status == "failed"
    )
    exit_code = 1 if failed else 0
    overall_status = "fail" if failed else "pass"

    gate_statuses = {
        "pack": pack_res.status,
        "poison": poison_res.status,
        "host": "fail" if (host_res.status == "warn" and fail_on_warning) else host_res.status,
        "trial": trial_res.status,
        "provenance": prov_res.status,
    }

    report: dict[str, Any] = {
        "schema_version": 1,
        "tool": "skillgate",
        "tool_version": __version__,
        "status": overall_status,
        "exit_code": exit_code,
        "target_name": tree.target_name,
        "package_sha256": tree.package_sha256,
        "file_count": len(tree.files),
        "summary": {
            "errors": error_count,
            "warnings": warning_count,
            "not_checked": len(not_checked),
            "gates": gate_statuses,
        },
        "metadata": {k: pack_res.metadata[k] for k in ("name", "description") if k in pack_res.metadata},
        "gates": {
            "pack": {
                "status": pack_res.status,
                "checked_references": pack_res.checked_references,
            },
            "poison": {
                "status": poison_res.status,
                "scanned_files": poison_res.scanned_files,
                "strict_network": poison_res.strict_network,
                "allowed_hosts": poison_res.allowed_hosts,
            },
            "host": {
                "status": gate_statuses["host"],
                "requested_host": host_res.requested_host,
                "hosts_evaluated": host_res.hosts_evaluated,
                "folder_name": host_res.folder_name,
                "skill_name": host_res.skill_name,
                "skill_md_lines": host_res.skill_md_lines,
            },
            "trial": trial_res.to_dict(),
            "provenance": prov_res.to_dict(),
        },
        "findings": findings,
        "not_checked": not_checked,
        "limitations": list(LIMITATIONS),
    }
    return report, exit_code


def _emit_error(exc: InputError) -> int:
    payload = {
        "error": {
            "code": exc.code,
            "message": exc.message,
            "location": exc.location,
        }
    }
    sys.stderr.write(json.dumps(payload, indent=2, ensure_ascii=True) + "\n")
    return 2


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning process exit code 0 (pass), 1 (fail), or 2 (error)."""
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
        if args.command != "check":  # pragma: no cover
            raise InputError("E_ARGUMENT", f"Unsupported command: {args.command}", "cli")
        out_path = _validate_out_path(args.out) if args.out is not None else None
        report, exit_code = audit_skill(
            args.target_dir,
            host=args.host,
            strict_network=args.strict_network,
            allow_hosts=args.allow_host,
            fail_on_warning=args.fail_on_warning,
            trial_path=args.trial,
            trust_commands=args.trust_commands,
            manifest_path=args.manifest,
            expected_commit=args.expected_commit,
            published_artifact=args.published_artifact,
        )
        if out_path is not None:
            try:
                out_path.mkdir(parents=False, exist_ok=False)
            except FileExistsError as exc:
                raise InputError(
                    "E_OUTPUT_EXISTS",
                    "Output path already exists; choose a new directory.",
                    args.out,
                ) from exc
            except OSError as exc:
                raise InputError("E_IO", f"Cannot create output directory: {exc}", args.out) from exc
            try:
                write_report_bundle(out_path, report)
            except OSError as exc:
                raise InputError("E_IO", f"Cannot write output bundle: {exc}", args.out) from exc
    except InputError as exc:
        return _emit_error(exc)

    output_text = render_json(report) if args.format == "json" else render_markdown(report)
    sys.stdout.write(output_text)
    return exit_code
