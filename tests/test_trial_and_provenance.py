"""Tests for Gate 4a (trial contract & rehearsal) and Gate 4b (release provenance)."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import stat
import sys
import tempfile
import unittest
import zipfile

from skillgate.cli import audit_skill
from skillgate.common import InputError

REPO_ROOT = Path(__file__).resolve().parent.parent
CLEAN_SKILL = REPO_ROOT / "examples" / "clean-skill"
CLEAN_TRIAL = REPO_ROOT / "examples" / "clean-trial.json"
COMMIT_HEX = "a" * 40


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_zip_bytes(entries: list[tuple[str, bytes, int]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data, mode in entries:
            info = zipfile.ZipInfo(name)
            info.external_attr = mode << 16
            zf.writestr(info, data)
    return buf.getvalue()


class TrialAndProvenanceGateTests(unittest.TestCase):
    def test_trial_without_trust_commands_is_skipped_and_never_executes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            marker = tmp_path / "executed.flag"
            contract = tmp_path / "contract.json"
            contract.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "steps": [
                            {
                                "name": "Create marker if executed",
                                "argv": [
                                    "{python}",
                                    "-c",
                                    f"from pathlib import Path; Path({str(marker)!r}).write_text('ran')",
                                ],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            report, code = audit_skill(CLEAN_SKILL, trial_path=contract, trust_commands=False)
            self.assertEqual(code, 0)
            self.assertFalse(marker.exists())
            self.assertEqual(report["gates"]["trial"]["status"], "skipped_untrusted")
            self.assertFalse(report["gates"]["trial"]["executed"])
            self.assertTrue(report["gates"]["trial"]["schema_valid"])

    def test_trial_contract_validation_and_argument_errors(self) -> None:
        with self.assertRaises(InputError) as ctx_arg:
            audit_skill(CLEAN_SKILL, trust_commands=True)
        self.assertEqual(ctx_arg.exception.code, "E_ARGUMENT")

        with tempfile.TemporaryDirectory() as tmp:
            bad_contract = Path(tmp) / "bad.json"
            bad_contract.write_text('{"version": 2, "steps": []}', encoding="utf-8")
            with self.assertRaises(InputError) as ctx_schema:
                audit_skill(CLEAN_SKILL, trial_path=bad_contract)
            self.assertEqual(ctx_schema.exception.code, "E_SCHEMA")

            dup_contract = Path(tmp) / "dup.json"
            dup_contract.write_text('{"version": 1, "version": 1, "steps": []}', encoding="utf-8")
            with self.assertRaises(InputError) as ctx_dup:
                audit_skill(CLEAN_SKILL, trial_path=dup_contract)
            self.assertEqual(ctx_dup.exception.code, "E_JSON")

    def test_trial_with_trust_commands_pass_fail_and_timeout(self) -> None:
        # Passing rehearsal on bundled example
        report_ok, code_ok = audit_skill(CLEAN_SKILL, trial_path=CLEAN_TRIAL, trust_commands=True)
        self.assertEqual(code_ok, 0)
        self.assertEqual(report_ok["gates"]["trial"]["status"], "passed")
        self.assertTrue(report_ok["gates"]["trial"]["executed"])
        self.assertEqual(report_ok["gates"]["trial"]["steps"][0]["status"], "passed")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            # Failing missing expected file
            missing_file_contract = tmp_path / "missing-file.json"
            missing_file_contract.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "steps": [
                            {
                                "name": "Expect missing file",
                                "argv": ["{python}", "-c", "print('ok')"],
                                "expected_files": ["does-not-exist.txt"],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            rep_fail, code_fail = audit_skill(CLEAN_SKILL, trial_path=missing_file_contract, trust_commands=True)
            self.assertEqual(code_fail, 1)
            self.assertEqual(rep_fail["gates"]["trial"]["status"], "failed")
            self.assertEqual(rep_fail["gates"]["trial"]["steps"][0]["missing_files"], ["does-not-exist.txt"])

            # Timeout step
            timeout_contract = tmp_path / "timeout.json"
            timeout_contract.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "steps": [
                            {
                                "name": "Sleep past timeout",
                                "argv": ["{python}", "-c", "import time; time.sleep(5)"],
                                "timeout_seconds": 0.2,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            rep_to, code_to = audit_skill(CLEAN_SKILL, trial_path=timeout_contract, trust_commands=True)
            self.assertEqual(code_to, 1)
            self.assertEqual(rep_to["gates"]["trial"]["steps"][0]["status"], "timeout")

    def test_provenance_argument_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "manifest.json"
            manifest.write_text("{}", encoding="utf-8")
            with self.assertRaises(InputError) as ctx1:
                audit_skill(CLEAN_SKILL, manifest_path=manifest)
            self.assertEqual(ctx1.exception.code, "E_ARGUMENT")

            with self.assertRaises(InputError) as ctx2:
                audit_skill(CLEAN_SKILL, manifest_path=manifest, expected_commit="not-hex")
            self.assertEqual(ctx2.exception.code, "E_ARGUMENT")

    def test_provenance_local_and_published_zip_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            zip_bytes = _make_zip_bytes(
                [("clean-skill/SKILL.md", b"---\nname: clean-skill\n---\n", stat.S_IFREG | 0o644)]
            )
            local_zip = base / "release.zip"
            local_zip.write_bytes(zip_bytes)

            rec_bytes = json.dumps(
                {
                    "source_commit": COMMIT_HEX,
                    "command": [sys.executable, "-m", "unittest"],
                    "exit_code": 0,
                }
            ).encode("utf-8")
            rec_file = base / "test-record.json"
            rec_file.write_bytes(rec_bytes)

            manifest_file = base / "manifest.json"
            manifest_file.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "source_commit": COMMIT_HEX,
                        "artifact": {
                            "path": "release.zip",
                            "sha256": _sha256(zip_bytes),
                            "published_url": "https://example.org/releases/release.zip",
                        },
                        "test_records": [{"path": "test-record.json", "sha256": _sha256(rec_bytes)}],
                    }
                ),
                encoding="utf-8",
            )

            # Local verification only
            rep_local, code_local = audit_skill(
                CLEAN_SKILL,
                manifest_path=manifest_file,
                expected_commit=COMMIT_HEX,
            )
            self.assertEqual(code_local, 0, rep_local)
            prov = rep_local["gates"]["provenance"]
            self.assertEqual(prov["status"], "verified_locally")
            self.assertFalse(prov["release_verified"])
            self.assertEqual(prov["local_validation"]["status"], "verified")
            self.assertEqual(prov["test_evidence"]["status"], "supplied_records_checked")

            # Operator-supplied matching published artifact
            pub_zip = base / "downloaded.zip"
            pub_zip.write_bytes(zip_bytes)
            rep_pub, code_pub = audit_skill(
                CLEAN_SKILL,
                manifest_path=manifest_file,
                expected_commit=COMMIT_HEX,
                published_artifact=pub_zip,
            )
            self.assertEqual(code_pub, 0)
            self.assertEqual(rep_pub["gates"]["provenance"]["status"], "bytes_match")
            self.assertEqual(rep_pub["gates"]["provenance"]["download"]["zip_entries_checked"], 1)
            self.assertFalse(rep_pub["gates"]["provenance"]["release_verified"])

            # Mismatched downloaded ZIP fails
            tampered_zip = base / "tampered.zip"
            tampered_zip.write_bytes(b"corrupted")
            rep_bad, code_bad = audit_skill(
                CLEAN_SKILL,
                manifest_path=manifest_file,
                expected_commit=COMMIT_HEX,
                published_artifact=tampered_zip,
            )
            self.assertEqual(code_bad, 1)
            self.assertEqual(rep_bad["gates"]["provenance"]["status"], "failed")

    def test_provenance_rejects_unsafe_zip_entries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            # Symlink mode in ZIP entry
            bad_zip_bytes = _make_zip_bytes([("clean-skill/link", b"/etc/passwd", stat.S_IFLNK | 0o777)])
            local_zip = base / "release.zip"
            local_zip.write_bytes(bad_zip_bytes)
            rec_bytes = json.dumps(
                {"source_commit": COMMIT_HEX, "command": ["python", "-V"], "exit_code": 0}
            ).encode("utf-8")
            (base / "rec.json").write_bytes(rec_bytes)
            manifest_file = base / "manifest.json"
            manifest_file.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "source_commit": COMMIT_HEX,
                        "artifact": {
                            "path": "release.zip",
                            "sha256": _sha256(bad_zip_bytes),
                            "published_url": "https://example.org/release.zip",
                        },
                        "test_records": [{"path": "rec.json", "sha256": _sha256(rec_bytes)}],
                    }
                ),
                encoding="utf-8",
            )
            rep, code = audit_skill(
                CLEAN_SKILL,
                manifest_path=manifest_file,
                expected_commit=COMMIT_HEX,
                published_artifact=local_zip,
            )
            self.assertEqual(code, 1)
            self.assertIn("symlink", rep["gates"]["provenance"]["error"].lower())


if __name__ == "__main__":
    unittest.main()
