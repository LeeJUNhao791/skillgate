# SkillGate

[English](README.md) · [简体中文](README.zh-CN.md)

[![CI](https://github.com/LeeJUNhao791/skillgate/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LeeJUNhao791/skillgate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/LeeJUNhao791/skillgate)](https://github.com/LeeJUNhao791/skillgate/releases/latest)
[![MIT License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**The `cargo publish --dry-run` for AI Agent Skills**: audit portability, prompt-injection and shell hazards, cross-host compatibility, trial contracts, and release provenance in one offline, zero-dependency Python 3.11+ command.

> Stable release [**v0.1.0**](https://github.com/LeeJUNhao791/skillgate/releases/tag/v0.1.0): GitHub tag `v0.1.0` matches `pyproject.toml` `0.1.0`; `skillgate --version` prints `skillgate 0.1.0` (`pip install skillgate` once published to PyPI). See [CHANGELOG.md](CHANGELOG.md).

![SkillGate 15-second terminal demo auditing clean-skill vs poisoned-skill](docs/assets/skillgate-demo.gif)

![SkillGate offline PASS vs FAIL audit comparison across Pack, Poison, Host, Trial, and Provenance gates](docs/assets/skillgate-demo.svg)

*Synthetic illustrative examples: `examples/clean-skill` passes static gates (`exit 0`), while `examples/poisoned-skill` blocks sibling escapes, hidden bidirectional Unicode, pipe-to-shell commands, unpinned installers, hardcoded local paths, redacted secret prefixes, and host mismatches (`exit 1`).*

## 15-Second Quickstart

Requires **Python 3.11+** with **zero third-party dependencies** for the core CLI and test suite. Run directly from the repository root (or `pip install --no-deps -e .`; `pip install skillgate` once published):

```sh
# 1. Self-audit SkillGate's own portable skill (PASS -> exit 0)
python -B -m skillgate check skills/skillgate --strict-network --format markdown

# 2. See what SkillGate catches on a synthetic poisoned fixture (FAIL -> exit 1)
python -B -m skillgate check examples/poisoned-skill --format markdown

# 3. Audit clean-skill and emit deterministic JSON + Markdown + HTML + SVG badge bundle
python -B -m skillgate check examples/clean-skill --out demo-report

# 4. Validate a trial contract statically without executing commands (trial: skipped_untrusted)
python -B -m skillgate check examples/clean-skill --trial examples/clean-trial.json

# 5. Run the standard-library unit test suite
python -B -m unittest discover -s tests -v
```

`--out <new_dir>` writes four deterministic artifacts (`report.json`, `report.md`, zero-script static `report.html`, and `skillgate-badge.svg`) into a **brand-new** directory. If the target already exists—including an **empty directory**—SkillGate refuses to overwrite it (`E_OUTPUT_EXISTS`, exit `2`).

## Audit Gates

| Gate | Module | What it checks |
|---|---|---|
| **1. Pack Portability** | `skillgate/pack_gate.py` | Regular non-symlink `SKILL.md` with exact case; flat single-line `name`/`description` frontmatter; relative Markdown links, reference definitions, and `scripts/`/`references/`/`assets/` inline paths; rejects sibling escapes (`../`), absolute host paths, escaping symlinks/junctions, missing files, and special files. |
| **2. Poison & Hygiene** | `skillgate/poison_gate.py` | Scans `SKILL.md`, Markdown docs, and scripts for zero-width/bidi/tag Unicode (`U+200B..U+200F`, `U+202A..U+202E`, `U+2060..U+2064`, `U+2066..U+2069`, mid-file `U+FEFF`, `U+E0000..U+E007F`), pipe-to-shell RCE (`curl`/`wget`/`irm` piped to shell/iex), unpinned `pip install`/`npx`/VCS installs, hardcoded `/Users/`/`/home/`/`C:\Users\` paths, secret prefixes (`ghp_`, `github_pat_`, `sk-`, `AKIA`, `AIza`, redacted in reports), plus optional `--strict-network` external URL allowlists. |
| **3. Cross-Host Compat** | `skillgate/host_gate.py` | Evaluates Claude Code, Codex, Gemini CLI, and Cursor conventions (`--host all\|claude\|codex\|gemini\|cursor`): lowercase hyphenated `name` matching directory slug, non-empty `description` (warning `>1024` chars), progressive disclosure warning if `SKILL.md > 1000` lines, and POSIX forward-slash link enforcement. |
| **4a. Trial Contract** | `skillgate/trial_gate.py` | With `--trial <contract.json>`, validates contract schema statically (`trial: skipped_untrusted`) without running anything. Only when `--trust-commands` is explicitly added are declared `argv` steps rehearsed (`shell=False`) inside an isolated temporary directory copy. |
| **4b. Release Provenance** | `skillgate/provenance_gate.py` | With `--manifest <manifest.json> --expected-commit <sha>` (and optional `--published-artifact <zip>`), verifies commit match, SHA-256 digests, test-record assertions, and safe ZIP entry metadata offline while honestly reporting `release_verified: false`. |

## CLI & Exit Codes

```text
python -B -m skillgate check <target_dir>
  [--host all|claude|codex|gemini|cursor]
  [--strict-network] [--allow-host DOMAIN ...]
  [--fail-on-warning]
  [--trial CONTRACT_JSON] [--trust-commands]
  [--manifest MANIFEST_JSON --expected-commit SHA] [--published-artifact ZIP]
  [--format json|markdown] [--out NEW_DIR]
```

| Exit Code | Meaning |
|---|---|
| `0` | All enabled gates pass (warning findings allowed unless `--fail-on-warning` is passed). |
| `1` | One or more gates failed (`--out` still writes reports and a `FAIL` SVG badge if requested). |
| `2` | Invalid arguments (`E_ARGUMENT`), unreadable input (`E_INPUT_INVALID` / `E_READ_ERROR` / `E_IO`), invalid JSON/schema (`E_JSON` / `E_SCHEMA`), or existing `--out` target (`E_OUTPUT_EXISTS`). |

## GitHub Action (`action.yml`) & Self-Contained Skill (`skills/skillgate`)

Use the composite action in CI workflows to gate pull requests touching agent skills:

```yaml
- uses: actions/checkout@v4
- uses: LeeJUNhao791/skillgate@v0.1.0
  with:
    target_dir: skills/my-skill
    strict_network: "true"
    out_dir: skillgate-report
```

SkillGate also ships a self-contained portable skill at [skills/skillgate/SKILL.md](skills/skillgate/SKILL.md), which passes `skillgate check skills/skillgate --strict-network` with zero findings.

## Optional Read-Only MCP Adapter (`server.py`)

For MCP clients, an optional decoupled adapter in [server.py](server.py) (with pinned dependencies in [requirements-mcp.txt](requirements-mcp.txt)) exposes a single strictly read-only tool:

- `skillgate_audit(skill_dir: str, host: str = "all")` — annotated with `read_only_hint=True` and `open_world_hint=False`.
- Runs static Pack, Poison, and Host gates only; it never accepts `--trust-commands`, never writes output files, and never makes network calls.

```sh
pip install -r requirements-mcp.txt
python server.py
```

## Honest Scope & Limits

- **Not a security sandbox or certification**: Static regex/AST/path hygiene rules detect documented hazards only; obfuscated payloads, dynamic runtime downloads, or transitive third-party dependencies are out of scope unless audited separately.
- **`--trust-commands` inherits host privileges**: Trial rehearsal runs declared commands in a temporary directory copy with `shell=False`, not inside a VM/container sandbox. Never pass `--trust-commands` on unreviewed skills.
- **`release_verified: false` by design**: Provenance verification checks supplied local files, SHA-256 digests, and ZIP headers offline; it does not rerun test records or verify cryptographic signatures / download origin trust.
- **Zero host path leaks**: Reports retain only skill directory basenames, relative POSIX paths, and a deterministic `package_sha256` fingerprint.

## Contributing, Security & License

See [CHANGELOG.md](CHANGELOG.md), [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Licensed under the [MIT License](LICENSE).
