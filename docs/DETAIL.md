# 命令守卫

“命令守卫”是 DSH Desktop / Web 的 `pwsh` 观察与可选强制插件。

## 控制入口

- 在 **Plugins → 命令守卫** 的插件详情或行配置中切换模式。

三种模式：

| 模式 | 行为 |
|---|---|
| 关闭 | `observe=false`、`enforce=false`，直接放行，不写观察日志 |
| 观察 | 记录 `pwsh` pre-execute 证据，不拦截 |
| 强制 | 按策略 deny/ask；`askMode` 默认 `deny` |

## 边界

只覆盖 `pwsh`。文件工具、PTC/`run_code`、outer transport 不在覆盖范围。保存模式后，下一次 `pwsh` 调用读取新设置。编辑策略文件内容后请重新启动配置档，以重新载入该文件。
