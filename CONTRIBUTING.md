# Contributing to SkillGate

Use Python 3.11 or newer. Core CLI and test dependencies must remain **Python standard library only** (`requirements-mcp.txt` is reserved strictly for the optional `server.py` MCP adapter).

1. Describe the portability, hygiene, cross-host, trial, or provenance issue using a minimal synthetic fixture.
2. Add a regression test under `tests/` and verify it fails before your fix.
3. Keep detection grammars and limits explicit; update `skills/skillgate/references/gates.md`, `README.md`, and `README.zh-CN.md` when rules change.
4. Run the full suite and self-checks before opening a PR:
   - `python -B -m unittest discover -s tests -v`
   - `python -B -m skillgate check skills/skillgate --strict-network`
   - `python -B -m skillgate check examples/poisoned-skill`
5. Never submit real private skills, real credentials/tokens, local workstation paths, or private logs.
6. Never add implicit command execution, network fetching, telemetry, or broad security-certification claims.

欢迎提交中文 issue 和 PR。请附最小公开合成样例与完整测试输出，严禁上传真实私钥/令牌、私有技能或本机隐私路径。
