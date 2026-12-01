# Official rule pack

本目录既是扫描器默认读取的规则包目录，也是**模块 `riantr/LunaShield` 的一个包**
（规则包本身不再是独立模块）。

- 规则包快照版本 = **模块根 `moon.mod` 的版本**；发布时 bump 版本并重新生成
  `manifest.json`。`pack.mbt` 的 `PACK_VERSION` / `MANIFEST_VERSION` 必须与之一致。
- `rules.json` / `taint.json` 是唯一数据源，`manifest.json` 保存两者的 SHA-256；
  `gen_rulepack.py` 负责同步三者，不要手工编辑摘要。
- `pack.mbt` 暴露版本与规则数，供消费方做编译期断言。
- 命名空间 `riantr` 必须与 mooncakes.io 的认证用户名一致，否则注册表以
  `User mismatch` 拒绝发布。

发布与消费（需要 mooncakes.io 账号）：

```bash
# 发布的是模块根，注册表每个版本只服务一个产物
moon publish
# 消费方
moon add riantr/LunaShield@0.2.0
```

发布由 CI 执行（见 `.github/workflows/release.yml`）：推送 `v*` 标签触发，
发布前跑完整门禁 `bash scripts/verify.sh`。

发布前后都应运行 `python3 scripts/gen_rulepack.py --check` 与
`bash scripts/check_rules_validate.sh`，确保摘要与规则内容一致。

源码仓库：https://github.com/riantr/LunaShield
