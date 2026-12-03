# SkillGate Gates and Limits

## Gate 1: Pack Portability (`pack_gate`)

- Requires a regular, non-symlink directory containing a regular, non-symlink `SKILL.md`.
- Validates bounded flat single-line `key: value` frontmatter (`name` and `description` required).
- Rejects parent-directory escapes, absolute paths, escaping symlinks/junctions, missing targets,
  and special files (FIFOs, sockets, devices).

## Gate 2: Static Hygiene (`poison_gate`)

Scans `SKILL.md`, Markdown documents, and script/config text files for:

- Invisible, bidirectional override, mid-file BOM, and Unicode tag-block characters (`U+200B..U+200F`,
  `U+202A..U+202E`, `U+2060..U+2064`, `U+2066..U+2069`, mid-file `U+FEFF`, `U+E0000..U+E007F`).
- Pipe-to-shell remote execution patterns (`curl`/`wget`/PowerShell remote fetch piped to shell/eval).
- Unpinned package or VCS installs lacking exact version pins (`==` for Python packages, `@version`
  for Node packages, or 40-char commit SHA for remote VCS URLs).
- Hardcoded workstation home directory paths and common credential token prefixes (redacted in reports).
- Optional `--strict-network` check flagging external HTTP(S) hosts outside `--allow-host` or
  frontmatter `allowed_hosts`.

## Gate 3: Cross-Host Compatibility (`host_gate`)

- Enforces lowercase hyphenated slug matching between folder name and `SKILL.md` `name` across
  Claude Code, Codex, Gemini CLI, and Cursor profiles.
- Checks non-empty `description` (warning above 1024 chars), warns if `SKILL.md` exceeds 1000 lines
  without progressive disclosure into a references subdirectory, and rejects non-POSIX backslashes in links.

## Gate 4: Trial & Provenance (`trial_gate`, `provenance_gate`)

- `--trial <contract.json>` validates schema statically (`skipped_untrusted`) unless
  `--trust-commands` is explicitly provided to rehearse argv steps in a temporary workspace copy.
- `--manifest <manifest.json> --expected-commit <sha>` checks SHA-256 checksums, test-record
  assertions, and optional release ZIP headers offline while keeping `release_verified: false`.

## Exit Codes

- `0`: All enabled gates pass (warnings allowed unless `--fail-on-warning` is passed).
- `1`: One or more gates failed.
- `2`: Invalid CLI arguments, unreadable input, bad contract/manifest JSON, or existing `--out`.
