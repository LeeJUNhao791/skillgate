---
name: skillgate
description: Audit AI agent skill directories offline for portability, prompt-injection/shell hazards, cross-host compatibility, trial contracts, and provenance.
---

# SkillGate

Run `skillgate` before publishing, sharing, or importing an AI agent skill directory.
The core CLI uses Python 3.11+ standard library only and performs no network requests,
installations, or command execution unless `--trust-commands` is explicitly supplied.

1. Read [gate rules and limits](references/gates.md) to review supported checks and boundaries.
2. Run a static audit on a target skill directory from the repository root:

```text
python -B -m skillgate check <skill-dir> --format markdown
```

3. Use `--out <new-dir>` to write deterministic `report.json`, `report.md`, zero-script
   `report.html`, and `skillgate-badge.svg` artifacts into a brand-new directory.
   Existing targets (even empty directories) are refused with exit code 2 (`E_OUTPUT_EXISTS`).
4. Add `--strict-network` (and `--allow-host <domain>`) to flag external HTTP(S) URLs
   outside a declared allowlist, or `--host claude|codex|gemini|cursor|all` to scope
   cross-host compatibility checks.
5. Add `--trial <contract.json>` to validate a v1 rehearsal contract statically (`skipped_untrusted`).
   Only add `--trust-commands` after manually reviewing every command and file in the skill.
6. Add `--manifest <manifest.json> --expected-commit <sha>` (and optional `--published-artifact <zip>`)
   to verify local digests, test-record assertions, and ZIP metadata offline.

A passing report establishes only that the documented bounded checks succeeded; it is not
a security sandbox or guarantee against obfuscated payloads or runtime host differences.
