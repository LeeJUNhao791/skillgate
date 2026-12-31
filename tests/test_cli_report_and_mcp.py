"""Tests for CLI exit codes, non-overwriting --out bundle, HTML/SVG hygiene, and MCP parity."""

from __future__ import annotations

import ast
from dataclasses import dataclass
import importlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
import xml.etree.ElementTree as ET

REPO_ROOT = Path(__file__).resolve().parent.parent
CLEAN_SKILL = REPO_ROOT / "examples" / "clean-skill"
POISONED_SKILL = REPO_ROOT / "examples" / "poisoned-skill"


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", "-m", "skillgate", *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )


class CliReportAndMcpTests(unittest.TestCase):
    def test_cli_exit_codes_and_deterministic_out_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            out1 = tmp_path / "pass-run-1"
            out2 = tmp_path / "pass-run-2"

            proc1 = _run_cli("check", str(CLEAN_SKILL), "--out", str(out1))
            proc2 = _run_cli("check", str(CLEAN_SKILL), "--out", str(out2))
            self.assertEqual(proc1.returncode, 0, proc1.stderr)
            self.assertEqual(proc2.returncode, 0, proc2.stderr)
            self.assertEqual(proc1.stdout, proc2.stdout)

            expected_files = ("report.json", "report.md", "report.html", "skillgate-badge.svg")
            for name in expected_files:
                self.assertTrue((out1 / name).is_file(), name)
                self.assertEqual((out1 / name).read_bytes(), (out2 / name).read_bytes(), name)

            report = json.loads((out1 / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(proc1.stdout, (out1 / "report.json").read_text(encoding="utf-8"))

            # Static HTML must contain zero scripts or external URLs and must not leak local root paths
            html_text = (out1 / "report.html").read_text(encoding="utf-8")
            self.assertNotIn("<script", html_text.lower())
            self.assertNotIn("http://", html_text.lower())
            self.assertNotIn("https://", html_text.lower())
            self.assertNotIn(str(REPO_ROOT), html_text)
            self.assertNotIn(str(REPO_ROOT), (out1 / "report.json").read_text(encoding="utf-8"))

            # SVG badge must parse as XML and embed PASS + full SHA-256
            svg_text = (out1 / "skillgate-badge.svg").read_text(encoding="utf-8")
            root = ET.fromstring(svg_text)
            self.assertTrue(root.tag.endswith("svg"))
            self.assertIn("PASS", svg_text)
            self.assertIn(report["package_sha256"], svg_text)

    def test_poisoned_example_fails_and_writes_fail_badge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "poison-out"
            proc = _run_cli("check", str(POISONED_SKILL), "--out", str(out_dir))
            self.assertEqual(proc.returncode, 1)
            report = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "fail")
            self.assertEqual(report["summary"]["gates"]["pack"], "fail")
            self.assertEqual(report["summary"]["gates"]["poison"], "fail")
            self.assertEqual(report["summary"]["gates"]["host"], "fail")
            svg_text = (out_dir / "skillgate-badge.svg").read_text(encoding="utf-8")
            ET.fromstring(svg_text)
            self.assertIn("FAIL", svg_text)

    def test_out_refuses_existing_file_nonempty_dir_and_empty_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            empty_dir = tmp_path / "existing-empty"
            empty_dir.mkdir()
            existing_file = tmp_path / "existing-file.txt"
            existing_file.write_text("keep", encoding="utf-8")
            nonempty_dir = tmp_path / "existing-nonempty"
            nonempty_dir.mkdir()
            (nonempty_dir / "sentinel.txt").write_text("untouched", encoding="utf-8")

            for target in (empty_dir, existing_file, nonempty_dir):
                with self.subTest(target=target.name):
                    proc = _run_cli("check", str(CLEAN_SKILL), "--out", str(target))
                    self.assertEqual(proc.returncode, 2)
                    self.assertEqual(proc.stdout, "")
                    err = json.loads(proc.stderr)
                    self.assertEqual(err["error"]["code"], "E_OUTPUT_EXISTS")

            self.assertEqual(existing_file.read_text(encoding="utf-8"), "keep")
            self.assertEqual((nonempty_dir / "sentinel.txt").read_text(encoding="utf-8"), "untouched")
            self.assertEqual(list(empty_dir.iterdir()), [])

    def test_invalid_cli_args_return_exit_2_json_on_stderr(self) -> None:
        proc = _run_cli("check", str(CLEAN_SKILL), "--unknown-flag")
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, "")
        err = json.loads(proc.stderr)
        self.assertEqual(err["error"]["code"], "E_ARGUMENT")

        proc_markdown = _run_cli("check", str(CLEAN_SKILL), "--format", "markdown")
        self.assertEqual(proc_markdown.returncode, 0)
        self.assertIn("# SkillGate Audit:", proc_markdown.stdout)

    def test_mcp_server_readonly_contract_and_parity(self) -> None:
        server_path = REPO_ROOT / "server.py"
        server_source = server_path.read_text(encoding="utf-8")
        tree = ast.parse(server_source, filename=str(server_path))
        tool_funcs = [
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "skillgate_audit"
        ]
        self.assertEqual(len(tool_funcs), 1)
        func_node = tool_funcs[0]
        arg_names = [arg.arg for arg in func_node.args.args]
        self.assertEqual(arg_names, ["skill_dir", "host"])

        # Verify no executable string literal in server.py invokes execution or write flags
        docstring = ast.get_docstring(func_node, clean=False)
        mod_doc = ast.get_docstring(tree, clean=False)
        code_strings = [
            node.value
            for node in ast.walk(tree)
            if isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and node.value not in {docstring, mod_doc}
        ]
        for forbidden in ("--trust-commands", "--out", "--trial", "--manifest"):
            self.assertNotIn(forbidden, code_strings)

        # Stub the optional `mcp` package in sys.modules using stdlib only to verify runtime parity
        saved_modules = {k: sys.modules.get(k) for k in ("mcp", "mcp.server", "mcp.server.mcpserver", "mcp.server.mcpserver.exceptions", "mcp.types", "server")}
        recorded_tools: list[dict[str, object]] = []
        try:
            mcp_pkg = types.ModuleType("mcp")
            mcp_server_pkg = types.ModuleType("mcp.server")
            mcp_server_inner = types.ModuleType("mcp.server.mcpserver")
            mcp_exc = types.ModuleType("mcp.server.mcpserver.exceptions")
            mcp_types = types.ModuleType("mcp.types")

            class FakeToolError(Exception):
                pass

            @dataclass
            class FakeToolAnnotations:
                read_only_hint: bool = False
                open_world_hint: bool = True

            class FakeMCPServer:
                def __init__(self, name: str) -> None:
                    self.name = name

                def tool(self, *, annotations: FakeToolAnnotations):
                    def decorator(fn):
                        recorded_tools.append({"name": fn.__name__, "annotations": annotations})
                        return fn
                    return decorator

                def run(self, transport: str = "stdio") -> None:
                    pass

            mcp_server_pkg.MCPServer = FakeMCPServer
            mcp_exc.ToolError = FakeToolError
            mcp_types.ToolAnnotations = FakeToolAnnotations

            sys.modules["mcp"] = mcp_pkg
            sys.modules["mcp.server"] = mcp_server_pkg
            sys.modules["mcp.server.mcpserver"] = mcp_server_inner
            sys.modules["mcp.server.mcpserver.exceptions"] = mcp_exc
            sys.modules["mcp.types"] = mcp_types
            sys.modules.pop("server", None)

            if str(REPO_ROOT) not in sys.path:
                sys.path.insert(0, str(REPO_ROOT))
            server_mod = importlib.import_module("server")

            self.assertEqual(len(recorded_tools), 1)
            self.assertEqual(recorded_tools[0]["name"], "skillgate_audit")
            ann = recorded_tools[0]["annotations"]
            self.assertTrue(ann.read_only_hint)
            self.assertFalse(ann.open_world_hint)

            cli_clean = json.loads(_run_cli("check", str(CLEAN_SKILL)).stdout)
            mcp_clean = server_mod.skillgate_audit(str(CLEAN_SKILL))
            self.assertEqual(mcp_clean.exit_code, 0)
            self.assertEqual(mcp_clean.report, cli_clean)

            cli_bad = json.loads(_run_cli("check", str(POISONED_SKILL), "--host", "claude").stdout)
            mcp_bad = server_mod.skillgate_audit(str(POISONED_SKILL), host="claude")
            self.assertEqual(mcp_bad.exit_code, 1)
            self.assertEqual(mcp_bad.report, cli_bad)

            with self.assertRaises(FakeToolError):
                server_mod.skillgate_audit(str(CLEAN_SKILL), host="invalid-host")
            with self.assertRaises(FakeToolError):
                server_mod.skillgate_audit(str(REPO_ROOT / "does-not-exist"))
        finally:
            for key, old_val in saved_modules.items():
                if old_val is None:
                    sys.modules.pop(key, None)
                else:
                    sys.modules[key] = old_val

    def test_demo_svg_and_mcp_requirements_valid(self) -> None:
        svg_path = REPO_ROOT / "docs" / "assets" / "skillgate-demo.svg"
        svg_text = svg_path.read_text(encoding="utf-8")
        root = ET.fromstring(svg_text)
        self.assertTrue(root.tag.endswith("svg"))
        self.assertIn("PASS", svg_text)
        self.assertIn("FAIL", svg_text)

        reqs = (REPO_ROOT / "requirements-mcp.txt").read_text(encoding="utf-8").strip()
        self.assertEqual(reqs, "mcp==2.3.0")

    def test_version_flag_matches_package_version(self) -> None:
        import skillgate

        proc = _run_cli("--version")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), f"skillgate {skillgate.__version__}")
        self.assertEqual(skillgate.__version__, "0.1.0")


if __name__ == "__main__":
    unittest.main()
