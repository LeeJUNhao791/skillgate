# Security Policy

## Scope Notice

SkillGate performs bounded static audits and optional explicit trial/provenance checks. A `PASS` result is **not** a security certification or runtime sandbox guarantee.

- Never run `--trust-commands` on unreviewed skills or contracts; commands execute with the current user's privileges.
- `server.py` exposes static Pack, Poison, and Host audits only and never runs `--trust-commands` or writes files.
- Provenance checks intentionally report `release_verified: false` unless independent cryptographic attestation is added externally.

## Reporting a Vulnerability

Please use GitHub's private vulnerability reporting channel if enabled for the repository. If no private channel is available, open an issue requesting private maintainer contact without posting exploit payloads, secrets, or private skill data.

安全漏洞请优先通过仓库私密安全报告通道反馈；若无私密入口，请在公开 issue 中仅请求私下联系，切勿公开披露利用细节、真实凭据或私有技能内容。
