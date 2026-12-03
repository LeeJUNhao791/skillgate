"""Gate 4a: Contract-based README/skill rehearsal gate (opt-in --trust-commands)."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import math
import os
from pathlib import Path, PureWindowsPath
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any

from .common import (
    MAX_JSON_BYTES,
    InputError,
    PackageTree,
    bounded_read_bytes,
    is_reparse_or_symlink,
    make_finding,
    make_not_checked,
    parse_strict_json,
)


SCOPE = (
    "Validates a v1 trial contract statically by default (trial: skipped_untrusted). "
    "Only when --trust-commands is explicitly passed are declared argv steps rehearsed in a "
    "temporary copied workspace without shell expansion. Not a security sandbox."
)

_MAX_CAPTURED_OUTPUT = 8192


@dataclass
class TrialResult:
    """Outputs of Gate 4a trial contract validation/rehearsal."""

    status: str
    executed: bool
    trust_commands: bool
    schema_valid: bool | None
    total_steps: int
    steps: list[dict[str, Any]] = field(default_factory=list)
    note: str = ""
    findings: list[dict[str, Any]] = field(default_factory=list)
    not_checked: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "status": self.status,
            "executed": self.executed,
            "trust_commands": self.trust_commands,
            "total_steps": self.total_steps,
            "steps": self.steps,
        }
        if self.schema_valid is not None:
            payload["schema_valid"] = self.schema_valid
        if self.note:
            payload["note"] = self.note
        return payload


def _validate_relative_path(value: Any) -> str:
    if not isinstance(value, str) or not value or "\\" in value or "\0" in value:
        raise ValueError("paths must be nonempty relative paths using forward slashes")
    path = Path(value)
    win = PureWindowsPath(value)
    if path.is_absolute() or win.drive or win.root or ".." in path.parts:
        raise ValueError(f"path must stay inside workspace: {value}")
    return value


def load_trial_contract(contract_path: Path) -> dict[str, Any]:
    """Read and validate a v1 trial contract JSON file."""
    raw = bounded_read_bytes(contract_path, MAX_JSON_BYTES, str(contract_path.name))
    try:
        data = parse_strict_json(raw)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise InputError("E_JSON", f"Invalid trial contract JSON: {exc}", contract_path.name) from exc

    try:
        if not isinstance(data, dict) or set(data) != {"version", "steps"}:
            raise ValueError("contract must contain exactly 'version' and 'steps'")
        if type(data["version"]) is not int or data["version"] != 1:
            raise ValueError("contract version must be integer 1")
        if not isinstance(data["steps"], list) or not data["steps"]:
            raise ValueError("steps must be a nonempty list")

        allowed = {"name", "argv", "cwd", "timeout_seconds", "expected_exit", "expected_files"}
        normalized_steps: list[dict[str, Any]] = []
        for raw_step in data["steps"]:
            if not isinstance(raw_step, dict) or set(raw_step) - allowed:
                raise ValueError("step contains unknown keys or is not an object")
            step = dict(raw_step)
            if not isinstance(step.get("name"), str) or not step["name"].strip():
                raise ValueError("step needs a nonempty string name")
            argv = step.get("argv")
            if (
                not isinstance(argv, list)
                or not argv
                or not all(isinstance(a, str) and "\0" not in a for a in argv)
                or not argv[0]
            ):
                raise ValueError("argv must be a nonempty string array with an executable")
            _validate_relative_path(step.setdefault("cwd", "."))
            timeout = step.setdefault("timeout_seconds", 30)
            if type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0:
                raise ValueError("timeout_seconds must be a finite positive number")
            if type(step.setdefault("expected_exit", 0)) is not int:
                raise ValueError("expected_exit must be an integer")
            files = step.setdefault("expected_files", [])
            if not isinstance(files, list):
                raise ValueError("expected_files must be a list")
            for item in files:
                _validate_relative_path(item)
            normalized_steps.append(step)
    except ValueError as exc:
        raise InputError("E_SCHEMA", f"Invalid trial contract schema: {exc}", contract_path.name) from exc

    return {"version": 1, "steps": normalized_steps}


def _verify_copyable_source(source: Path) -> None:
    if not source.is_dir() or is_reparse_or_symlink(source):
        raise ValueError("source must be a real directory, not a symlink/junction")
    for root, dirs, files in os.walk(source):
        dirs[:] = [name for name in dirs if name not in {".git", "__pycache__"}]
        for name in dirs + files:
            path = Path(root) / name
            if is_reparse_or_symlink(path):
                raise ValueError(f"source contains symlink or reparse point: {path.relative_to(source).as_posix()}")
            mode = path.lstat().st_mode
            if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
                raise ValueError(f"source contains special file: {path.relative_to(source).as_posix()}")


def _inside_workspace(workspace: Path, rel_name: str) -> Path:
    candidate = workspace / rel_name
    resolved = candidate.resolve()
    if not resolved.is_relative_to(workspace):
        raise ValueError(f"resolved path escapes workspace: {rel_name}")
    return resolved


def _stop_process(process: subprocess.Popen[bytes]) -> None:
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass
        if process.poll() is None:
            process.kill()
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    process.wait()


def _read_bounded_snippet(path: Path) -> str:
    data = path.read_bytes()
    truncated = len(data) > _MAX_CAPTURED_OUTPUT
    text = data[:_MAX_CAPTURED_OUTPUT].decode("utf-8", errors="replace")
    return f"{text}\n...[truncated]" if truncated else text


def _execute_step(step: dict[str, Any], index: int, workspace: Path, log_dir: Path) -> dict[str, Any]:
    argv = list(step["argv"])
    if argv[0] == "{python}":
        argv[0] = sys.executable

    stdout_path = log_dir / f"step-{index:03d}.stdout.txt"
    stderr_path = log_dir / f"step-{index:03d}.stderr.txt"
    result: dict[str, Any] = {
        "name": step["name"],
        "declared_argv": step["argv"],
        "cwd": step["cwd"],
        "expected_exit": step["expected_exit"],
        "actual_exit": None,
        "status": "failed",
        "missing_files": [],
        "stdout_snippet": "",
        "stderr_snippet": "",
    }
    start = time.monotonic()
    with stdout_path.open("wb") as out_stream, stderr_path.open("wb") as err_stream:
        try:
            cwd = _inside_workspace(workspace, step["cwd"])
            process = subprocess.Popen(
                argv,
                cwd=cwd,
                stdin=subprocess.DEVNULL,
                stdout=out_stream,
                stderr=err_stream,
                shell=False,
                start_new_session=os.name != "nt",
            )
            try:
                result["actual_exit"] = process.wait(timeout=step["timeout_seconds"])
            except subprocess.TimeoutExpired:
                _stop_process(process)
                result["actual_exit"] = process.returncode
                result["status"] = "timeout"
        except (OSError, ValueError) as exc:
            result["status"] = "launch_error"
            result["error"] = str(exc)

    result["stdout_snippet"] = _read_bounded_snippet(stdout_path)
    result["stderr_snippet"] = _read_bounded_snippet(stderr_path)

    if result["status"] == "failed":
        for name in step["expected_files"]:
            try:
                target = _inside_workspace(workspace, name)
                exists = not is_reparse_or_symlink(target) and target.is_file()
            except ValueError:
                exists = False
            if not exists:
                result["missing_files"].append(name)
        if result["actual_exit"] == step["expected_exit"] and not result["missing_files"]:
            result["status"] = "passed"

    result["duration_seconds"] = round(time.monotonic() - start, 3)
    return result


def run_trial_gate(
    tree: PackageTree,
    contract_path: Path | None,
    *,
    trust_commands: bool = False,
) -> TrialResult:
    """Validate and optionally rehearse a trial contract in an isolated workspace copy."""
    if contract_path is None:
        return TrialResult(
            status="not_run",
            executed=False,
            trust_commands=False,
            schema_valid=None,
            total_steps=0,
            not_checked=[
                make_not_checked(
                    "trial",
                    "TRIAL_NOT_REQUESTED",
                    ".",
                    detail="No --trial contract supplied; runtime rehearsal not run.",
                )
            ],
        )

    contract = load_trial_contract(contract_path)
    total_steps = len(contract["steps"])

    if not trust_commands:
        return TrialResult(
            status="skipped_untrusted",
            executed=False,
            trust_commands=False,
            schema_valid=True,
            total_steps=total_steps,
            note="Contract schema validated; steps were NOT executed without --trust-commands.",
            not_checked=[
                make_not_checked(
                    "trial",
                    "TRIAL_SKIPPED_UNTRUSTED",
                    contract_path.name,
                    detail="Contract validated statically; pass --trust-commands to execute steps.",
                )
            ],
        )

    try:
        _verify_copyable_source(tree.root)
    except (OSError, ValueError) as exc:
        return TrialResult(
            status="failed",
            executed=False,
            trust_commands=True,
            schema_valid=True,
            total_steps=total_steps,
            note=str(exc),
            findings=[
                make_finding(
                    "trial",
                    "error",
                    "TRIAL_UNSAFE_SOURCE",
                    ".",
                    detail=str(exc),
                )
            ],
        )

    executed_steps: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    overall_status = "passed"

    with tempfile.TemporaryDirectory(prefix="skillgate-trial-") as tmpdir:
        tmp_root = Path(tmpdir)
        workspace = (tmp_root / "workspace").resolve()
        log_dir = tmp_root / "logs"
        log_dir.mkdir()
        shutil.copytree(tree.root, workspace, ignore=shutil.ignore_patterns(".git", "__pycache__"))

        for index, step in enumerate(contract["steps"], 1):
            step_result = _execute_step(step, index, workspace, log_dir)
            executed_steps.append(step_result)
            if step_result["status"] != "passed":
                overall_status = "failed"
                detail = (
                    f"Trial step {index} ('{step['name']}') ended with {step_result['status']} "
                    f"(actual_exit={step_result['actual_exit']}, expected_exit={step['expected_exit']})."
                )
                findings.append(
                    make_finding(
                        "trial",
                        "error",
                        "TRIAL_STEP_FAILED",
                        contract_path.name,
                        index,
                        step["name"],
                        detail,
                    )
                )
                break

    return TrialResult(
        status=overall_status,
        executed=True,
        trust_commands=True,
        schema_valid=True,
        total_steps=total_steps,
        steps=executed_steps,
        findings=findings,
    )
