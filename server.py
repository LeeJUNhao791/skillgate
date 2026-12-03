"""Optional strictly read-only MCP adapter exposing static SkillGate audits."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations


REPO_ROOT = Path(__file__).resolve().parent
ALLOWED_HOSTS = ("all", "claude", "codex", "gemini", "cursor")
mcp = MCPServer("skillgate")


@dataclass
class SkillAuditResult:
    """Result returned by the read-only SkillGate MCP tool."""

    exit_code: int
    report: dict[str, Any]


@mcp.tool(annotations=ToolAnnotations(read_only_hint=True, open_world_hint=False))
def skillgate_audit(skill_dir: str, host: str = "all") -> SkillAuditResult:
    """Run static Pack, Poison, and Host audits on a local AI agent skill directory.

    Strictly read-only: never executes trial commands, never passes --trust-commands,
    never fetches network URLs, and never writes output files.
    """
    if host not in ALLOWED_HOSTS:
        raise ToolError(f"Unsupported host '{host}'; choose one of {', '.join(ALLOWED_HOSTS)}.")
    if not isinstance(skill_dir, str) or not skill_dir.strip() or "\x00" in skill_dir:
        raise ToolError("skill_dir must be a nonempty path string without NUL bytes.")

    env = dict(os.environ)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{REPO_ROOT}{os.pathsep}{existing_pp}" if existing_pp else str(REPO_ROOT)
    )

    command = [
        sys.executable,
        "-B",
        "-m",
        "skillgate",
        "check",
        "--host",
        host,
        "--format",
        "json",
        "--",
        skill_dir,
    ]
    try:
        completed = subprocess.run(
            command,
            cwd=str(REPO_ROOT),
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ToolError(f"SkillGate static audit did not finish: {exc}") from exc

    if completed.returncode == 2:
        stderr_text = completed.stderr.decode("utf-8", errors="replace").strip()
        try:
            err_payload = json.loads(stderr_text)
            err = err_payload.get("error", {})
            raise ToolError(f"[{err.get('code', 'E_INPUT')}] {err.get('message', stderr_text)}")
        except (ValueError, AttributeError) as exc:
            raise ToolError(f"Invalid SkillGate input: {stderr_text[:500]}") from exc

    try:
        report = json.loads(completed.stdout.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ToolError("SkillGate returned invalid JSON output.") from exc

    if not isinstance(report, dict) or completed.returncode not in (0, 1) or report.get("exit_code") != completed.returncode:
        raise ToolError("Unexpected SkillGate audit response.")

    return SkillAuditResult(exit_code=completed.returncode, report=report)


if __name__ == "__main__":  # pragma: no cover
    mcp.run(transport="stdio")
