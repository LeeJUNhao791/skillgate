# Changelog

## v0.1.0-preview.1 — 2026-12-03

Initial source preview of **SkillGate**, a zero-dependency Python 3.11+ standard-library audit CLI for AI agent skills.

- **Gate 1 (`skillgate/pack_gate.py`)**: Validate regular non-symlink `SKILL.md` with bounded flat YAML frontmatter (`name`, `description`), local Markdown links/definitions/inline paths, sibling boundary escapes, absolute paths, symlink/junction escapes, and special files.
- **Gate 2 (`skillgate/poison_gate.py`)**: Scan `SKILL.md`, Markdown docs, and scripts for zero-width/bidi/tag Unicode characters, pipe-to-shell remote execution, unpinned `pip install` / `npx` / VCS installs, hardcoded local host paths, common secret token prefixes (redacted in reports), and optional `--strict-network` external URL allowlists.
- **Gate 3 (`skillgate/host_gate.py`)**: Check Claude Code, Codex, Gemini CLI, and Cursor cross-host conventions (folder vs `name` slug parity, description length budget, `>1000`-line `SKILL.md` bloat warning, POSIX forward-slash link enforcement, and Cursor `.mdc` frontmatter checks).
- **Gate 4 (`skillgate/trial_gate.py`, `skillgate/provenance_gate.py`)**: Validate v1 trial contracts statically by default (`skipped_untrusted`) with opt-in `--trust-commands` rehearsal in isolated temporary workspaces; verify release manifests, commit hashes, SHA-256 digests, test-record assertions, and ZIP headers offline (`release_verified: false`).
- **Deterministic Reports & Non-Overwriting `--out`**: Emit `report.json`, `report.md`, zero-script static `report.html`, and `skillgate-badge.svg` (`PASS`/`FAIL` with package `SHA-256`) into strictly new directories, refusing existing paths including empty directories (`E_OUTPUT_EXISTS`, exit `2`).
- **Ecosystem Integrations**: Add decoupled read-only MCP adapter (`server.py` + `requirements-mcp.txt` pinned to `mcp==2.3.0`), self-contained `skills/skillgate/SKILL.md`, composite GitHub Action (`action.yml`), clean/poisoned example fixtures, and stdlib `unittest` suite.
