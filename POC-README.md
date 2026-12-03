# POC-README · dsh-guard-assurance P0

> Historical P0 notes (2026-12-01). Current behavior is in `README.md`,
> `COMPATIBILITY.md`, and `docs/COVERAGE.md`. P1-C observe and P1-D enforce now
> exist and are off by default; "no-op" below refers to the default path.

> 状态：**内部 P0 PoC / 插件骨架**（2026-12-01）｜不安装、不改默认 profile、不启用 Auto、不联网、不发送。
> 定位：**default-safe assurance/evidence companion**，不是产品、不是通用权限网关、不是认证。

## 1. 范围

本 PoC 验证四件事：

1. DSH Host-only bundle 骨架可被识别（`package.json.dsh.bundle.patch` + `cordis.patch.yml`）；
2. 策略 schema/示例仅覆盖 **`pwsh`**，文件/PTC/outer 明确不在范围；
3. 证据 schema v0 能表达决策事件、策略 provenance、回执，并可用规范化 hash 链复算；
4. 独立离线 verifier 能检出篡改/缺件/时间倒序/版本不符；至少两种只读来源可映射。

## 2. 覆盖矩阵（关键）

| 面 | 状态 | 说明 |
|---|---|---|
| `pwsh` 命令规则 | **覆盖（策略层）** | 示例 allow/deny/ask；不等于运行时强制 |
| 文件工具 | **未覆盖** | 依赖原生沙箱；证据记为 unknown/not-covered |
| PTC / `run_code` | **未覆盖** | 直接 Node 副作用不在策略/verifier 范围 |
| outer transport | **未覆盖** | 不拦截、不审查、不声称保护 |
| approval/Auto | **未启用** | 无 answerer、无 Auto、无 Full access |
| 插件运行时 | **骨架 no-op** | `index.js` 仅校验 config，不注册 hook/tool |

**不得**把本 PoC 描述为"全工具保护""认证""C9/G-3 通过"；证据层只提供可复核记录，不替代运行时安全。

## 3. 目录

```
package.json                 # dsh.bundle.patch 声明；无依赖
cordis.patch.yml             # Host 插件 insert
index.js                     # P0 apply()：无 runtime hook
policy.schema.json           # 仅 pwsh；not_covered=file/ptc/outer
policies/example-pwsh-policy.json
evidence.schema.json         # v0 事件/策略/回执/链
lib/canonical.mjs            # 规范化 JSON + SHA-256 + event/receipt hash
lib/policy.mjs               # pwsh 评估（其他工具 unknown）
lib/evidence.mjs             # 生成 canonical evidence
verifier/verify.mjs          # 离线 CLI + 纯函数
adapters/                    # approval-log / perm-gate / hook-audit（只读）
adapters/samples/            # 合成样例（非真实日志）
tests/run-tests.mjs          # verifier 负例 + 适配器 + T1-T20 离线子集
tests/t1-t20-offline.json
examples/evidence-valid.json # 生成的合法证据样例
```

## 4. 规范化/hash 规则

- JSON 规范化：对象键递归排序，去除无意义空白，UTF-8；
- `event.hash = SHA256(canonical(event 去掉 hash))`；
- 首事件 `prev_hash = 64 个 0`，后续 `prev_hash = 前一事件 hash`；
- `chain.head_hash = 最后事件 hash`；`chain.count = 事件数`；
- `policy.sha256 = SHA256(canonical(policy 文件))`；
- `receipt.sha256 = SHA256(canonical(receipt 去掉 sha256))`；verifier 亦可用 `--receipt` 对原始回执文件复算。

## 5. 验收结果（本地实测）

| 项 | 结果 |
|---|---|
| `node tests/run-tests.mjs` | **18/18 通过，0 失败** |
| verifier 负例 | 篡改、缺件、时间倒序、版本不符、策略不符、回执文件不符均检出 |
| 适配器 | approval-log 3 条 / perm-gate 2 条 / hook-audit 2 条（过滤 PreToolUse） |
| T1-T20 离线子集 | **13 个离线用例通过**；T14-T20 共 7 个标记 `offline:false`（需隔离 profile/审批/指标/会话见证） |
| verifier CLI | `examples/evidence-valid.json` → `VERIFY OK`，exit 0 |
| 语法检查 | 所有 `.mjs` 与 `index.js` 通过 `node --check` |

复现：

```sh
node tests/run-tests.mjs
node verifier/verify.mjs --evidence examples/evidence-valid.json --policy policies/example-pwsh-policy.json --expected-version 0.1.0-poc
```

## 6. 不做清单（P0 明确）

- 不安装到默认 profile、不改 profile 的 `package.json`/preset、不运行 DSH 包内脚本；
- 不做 UI/审批面板/通用网关；不启用 Auto；不启用 Full access；
- 不声称覆盖文件/PTC/outer；不声称认证/100% 安全/全工具保护；
- 不联网、不发送、不写回任何来源日志；
- 不把合成 adapter 样例当官方日志兼容性证明。

## 7. 已知局限/残余风险

- `index.js` 是 no-op 骨架，安装也不会产生运行时拦截；这是 P0 的有意设计。
- adapter 字段映射基于合成样例；官方 approval/perm-gate/hook-audit 字段需在 P1 对安装版本确认。
- verifier 验证的是证据内部一致性/绑定性，不验证 OS 实际执行结果或外部真实性。
- 证据链可被整体替换并重建；需要外部锚/签名/回执才能提升可信度（P1+）。
- T14-T20 未执行，不能据此声称 Auto/迁移/指标行为已验证。

## 8. 边界

不判 G-3；不构成 C9/readiness/scope；不替代外部审阅；不宣称通过。插件安装/试用属 P1，须隔离 profile 与用户授权。

## 9. P1-B 版本验证（2026-12-02）

| DSH runtime | 隔离 profile | 结果 |
|---|---|---|
| `0.2.1-rc.3` | `guard-poc` | **PASS**：headless live，local `node` 工具，stdout `123` |
| `0.2.2-rc.5` | `guard-poc-022` | **PASS**：headless live，local `node` 工具，stdout `123` |
| `0.2.3-alpha.3` (alpha) | `guard-poc-023` | **PASS bounded**：allow/deny/ask-default-deny；证据 18 events / `VERIFY OK` |

- 每个 profile 的 headless/credentials 包与 runtime 精确同版本；不混装。
- `0.2.1-rc.3` 的 headless 不支持 `--permission-mode`；权限来自 profile 默认 preset。
- 两版本均未改默认 profile；插件仍为 no-op，未产生运行时拦截。
- 不覆盖文件/PTC/outer；不声称认证/全工具保护。详见 `COMPATIBILITY.md`。

## 10. P1-C observe-only（默认关闭）

- `index.js` 支持 `observe: true`：注册 `tools/pre-execute`，仅记录 `pwsh`，**始终 `next()`**，不 deny/ask/rewrite。
- `observe !== true` 完全 no-op；启用需 `evidenceDir`。
- `tools/observe-to-evidence.mjs` 将 `observed.jsonl` 转为 schema-valid evidence：
  - `decision=unknown`（观察，不是运行时决策）；
  - `mode=observe`、`enforced=false`、`policy_decision=<离线策略结果>`、`actual_outcome=unknown`；
  - verifier 校验 source enum、mode/enforced/outcome 一致性、链/哈希/时间/版本。
- 实测：0.2.1-rc.3 与 0.2.2-rc.5 各一次 observe→convert→verify，均 `VERIFY OK`；工具未被拦截。
- 限制：不是 enforcement；命令文本可能敏感，仅本地；文件/PTC/outer 未覆盖。

## 11. P1-D pwsh enforcement（默认关闭）

- `enforce: true` + `policyFile`：仅 `pwsh`，`deny`/`ask`/`allow`；`unknown` fail-closed。
- `askMode` 默认 **`deny`**（fail-closed）；`askMode: native` 才返回 DSH native ask。
- 0.2.1-rc.3 live：allow 执行、deny 拦截、native ask 无回答方不执行。
- 0.2.2-rc.5 live：allow 执行、deny 拦截；**native ask 在 headless 被执行**，故默认改 deny，复测 ask 被拦截。
- 证据：`mode=enforce`、`enforced=true`、`policy_decision`、`actual_outcome=blocked`（deny）。
- 不覆盖文件/PTC/outer；无 UI/网关/rewrite；测试 18/18。



