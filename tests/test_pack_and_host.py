"""Tests for Gate 1 (pack portability) and Gate 3 (cross-host compatibility)."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from skillgate.cli import audit_skill
from skillgate.common import InputError

REPO_ROOT = Path(__file__).resolve().parent.parent


def _write_skill(
    root: Path,
    *,
    name: str | None = None,
    description: str | None = "Clean test skill.",
    body: str = "# Demo\n\nSee [guide](references/guide.md).\n",
    extra_lines: int = 0,
) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    fm = ["---"]
    if name is not None:
        fm.append(f"name: {name}")
    if description is not None:
        fm.append(f"description: {description}")
    fm.append("---")
    lines = [*fm, "", body]
    if extra_lines:
        lines.extend(f"Line {idx}" for idx in range(extra_lines))
    (root / "SKILL.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    refs = root / "references"
    refs.mkdir(exist_ok=True)
    (refs / "guide.md").write_text("# Guide\n\nAll good.\n", encoding="utf-8")
    return root


class PackAndHostGateTests(unittest.TestCase):
    def test_bundled_skill_and_clean_example_pass(self) -> None:
        for rel in ("skills/skillgate", "examples/clean-skill"):
            with self.subTest(skill=rel):
                report, code = audit_skill(REPO_ROOT / rel, strict_network=True)
                self.assertEqual(code, 0)
                self.assertEqual(report["status"], "pass")
                self.assertEqual(report["summary"]["gates"]["pack"], "pass")
                self.assertEqual(report["summary"]["gates"]["poison"], "pass")
                self.assertEqual(report["summary"]["gates"]["host"], "pass")

    def test_missing_or_non_dir_skill_raises_input_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            missing = tmp_path / "does-not-exist"
            with self.assertRaises(InputError) as ctx1:
                audit_skill(missing)
            self.assertEqual(ctx1.exception.code, "E_INPUT_INVALID")

            empty_dir = tmp_path / "empty-skill"
            empty_dir.mkdir()
            with self.assertRaises(InputError) as ctx2:
                audit_skill(empty_dir)
            self.assertEqual(ctx2.exception.code, "E_INPUT_INVALID")

    def test_frontmatter_validation_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            skill = Path(tmp) / "bad-fm"
            skill.mkdir()
            (skill / "SKILL.md").write_text("---\nname: bad-fm\nname: bad-fm\n---\n# Hi\n", encoding="utf-8")
            report, code = audit_skill(skill)
            self.assertEqual(code, 1)
            codes = {f["code"] for f in report["findings"]}
            self.assertIn("METADATA_INVALID", codes)
            self.assertIn("METADATA_REQUIRED", codes)

            skill2 = Path(tmp) / "yaml-nested"
            skill2.mkdir()
            (skill2 / "SKILL.md").write_text(
                "---\nname: yaml-nested\ndescription: |\n  multiline\n---\n# Hi\n",
                encoding="utf-8",
            )
            report2, code2 = audit_skill(skill2)
            self.assertEqual(code2, 1)
            self.assertIn("METADATA_UNSUPPORTED", {f["code"] for f in report2["findings"]})

    def test_sibling_escape_missing_file_and_absolute_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            skill = _write_skill(
                Path(tmp) / "portability-skill",
                name="portability-skill",
                body=(
                    "1. [escape](../sibling/secret.txt)\n"
                    "2. [missing](references/missing.md)\n"
                    "3. [abs](/etc/passwd)\n"
                    "4. [dir](references)\n"
                    "5. [ref][guide-ref]\n"
                    "6. Inline `scripts/nonexistent.py`\n\n"
                    "[guide-ref]: references/guide.md\n"
                ),
            )
            report, code = audit_skill(skill)
            self.assertEqual(code, 1)
            codes = {f["code"] for f in report["findings"]}
            self.assertTrue(
                {"OUTSIDE_PACKAGE", "MISSING_FILE", "ABSOLUTE_PATH", "NOT_FILE"}.issubset(codes),
                codes,
            )

    def test_symlink_and_junction_escapes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            outside = tmp_path / "outside"
            outside.mkdir()
            (outside / "secret.txt").write_text("top secret\n", encoding="utf-8")

            skill = _write_skill(tmp_path / "link-skill", name="link-skill")
            link_path = skill / "references" / "escape.md"
            created_link = False
            try:
                os.symlink(outside / "secret.txt", link_path)
                created_link = True
            except OSError:
                if os.name == "nt":
                    proc = subprocess.run(
                        ["cmd", "/c", "mklink", "/J", str(skill / "junction-out"), str(outside)],
                        capture_output=True,
                    )
                    created_link = proc.returncode == 0
            if not created_link:
                self.skipTest("Symlink/junction creation not permitted in this environment.")

            report, code = audit_skill(skill)
            self.assertEqual(code, 1)
            self.assertIn("OUTSIDE_PACKAGE", {f["code"] for f in report["findings"]})

    def test_special_file_rejected_posix(self) -> None:
        if os.name == "nt" or not hasattr(os, "mkfifo"):
            self.skipTest("POSIX FIFO not supported on this platform.")
        with tempfile.TemporaryDirectory() as tmp:
            skill = _write_skill(Path(tmp) / "fifo-skill", name="fifo-skill")
            os.mkfifo(skill / "pipe.fifo")
            report, code = audit_skill(skill)
            self.assertEqual(code, 1)
            self.assertIn("SPECIAL_FILE", {f["code"] for f in report["findings"]})

    def test_host_gate_slug_mismatch_bloat_warning_and_posix_links(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            # Mismatch & backslash path
            mismatch = _write_skill(
                tmp_path / "actual-folder",
                name="Different_Name",
                body="See [guide](references\\guide.md).\n",
            )
            report, code = audit_skill(mismatch, host="claude")
            self.assertEqual(code, 1)
            codes = {f["code"] for f in report["findings"]}
            self.assertIn("HOST_NAME_MISMATCH", codes)
            self.assertIn("INVALID_SKILL_SLUG", codes)
            self.assertIn("NON_POSIX_LINK_PATH", codes)

            # >1000-line bloat is warning by default (exit 0), fails with --fail-on-warning (exit 1)
            bloated = _write_skill(
                tmp_path / "bloated-skill",
                name="bloated-skill",
                description="A" * 1050,
                extra_lines=1005,
            )
            rep_warn, code_warn = audit_skill(bloated, host="all")
            self.assertEqual(code_warn, 0)
            self.assertEqual(rep_warn["summary"]["gates"]["host"], "warn")
            warn_codes = {f["code"] for f in rep_warn["findings"] if f["severity"] == "warning"}
            self.assertIn("SKILL_MD_BLOAT", warn_codes)
            self.assertIn("DESCRIPTION_TOO_LONG", warn_codes)

            rep_strict, code_strict = audit_skill(bloated, host="all", fail_on_warning=True)
            self.assertEqual(code_strict, 1)
            self.assertEqual(rep_strict["summary"]["gates"]["host"], "fail")

    def test_cursor_mdc_frontmatter_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            skill = _write_skill(Path(tmp) / "cursor-skill", name="cursor-skill")
            (skill / "rule.mdc").write_text("# Missing frontmatter\n", encoding="utf-8")
            report, code = audit_skill(skill, host="cursor")
            self.assertEqual(code, 0)
            self.assertIn("CURSOR_MDC_FRONTMATTER", {f["code"] for f in report["findings"]})


if __name__ == "__main__":
    unittest.main()
