# Official rule pack

This directory is both the rule pack the scanner reads by default and **a
package of the module `riantr/LunaShield`** (the rule pack is no longer a
module of its own).

- The rule pack snapshot version = **the module root's `moon.mod` version**;
  a release bumps the version and regenerates `manifest.json`. The
  `PACK_VERSION` / `MANIFEST_VERSION` in `pack.mbt` have to agree with it.
- `rules.json` / `taint.json` are the only data sources, `manifest.json`
  holds the SHA-256 of both, and `gen_rulepack.py` keeps the three in sync —
  do not edit the digests by hand.
- `pack.mbt` exposes the version and the rule count, so a consumer can assert
  on them at compile time.
- The namespace `riantr` has to equal the authenticated username on
  mooncakes.io, or the registry refuses the publish with `User mismatch`.

Publishing and consuming (a mooncakes.io account is required):

```bash
# what gets published is the module root: the registry serves one artifact per version
moon publish
# consuming
moon add riantr/LunaShield@0.4.10
```

The publish runs in CI (see `.github/workflows/release.yml`): pushing a `v*`
tag triggers it, and the full gate `bash scripts/verify.sh` runs before
anything is published.

Run `python3 scripts/gen_rulepack.py --check` and
`bash scripts/check_rules_validate.sh` before and after a publish, so the
digests and the rule content stay in agreement.

Source repository: https://github.com/riantr/LunaShield
