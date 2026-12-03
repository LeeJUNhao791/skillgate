## Summary

## Verification

- `python -B -m unittest discover -s tests -v`:
- `python -B -m skillgate check skills/skillgate --strict-network`:
- Platforms tested:
- Skips or limitations:

## Checklist

- [ ] Core CLI and `tests/` use Python 3.11+ standard library only (zero third-party deps).
- [ ] `--out` non-overwriting behavior (`E_OUTPUT_EXISTS`) and deterministic reports preserved.
- [ ] `README.md`, `README.zh-CN.md`, and `skills/skillgate/references/gates.md` updated if rules changed.
- [ ] No real secrets, local paths, or automatic untrusted execution added.
