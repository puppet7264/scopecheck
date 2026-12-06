# ScopeCheck

**先界定范围，再看可复核的信号。** ScopeCheck 是一个原创、离线运行的轻量仓库安全检查 CLI。它受近期热门的 AI 代理安全审计工具方向启发，但不是其官方版本，也不复用其代码或品牌。

## 快速开始

要求 Python 3.10+，无需第三方运行时依赖：

```bash
python -m unittest discover -s tests -v
python -m scopecheck.cli ./your-repo -o findings.json
# 若通过 pip 安装本项目：
scopecheck ./your-repo --exclude generated -o findings.json
```

命中发现时进程返回码为 `1`，无发现为 `0`；参数或扫描目标错误由命令行报告。可使用多次 `--exclude DIR` 排除相对目录。

## 当前检查规则

- `SC001`：疑似明文 API key / token / secret / password 赋值（证据文本中的匹配值会遮蔽）
- `SC002`：PEM 私钥标记
- `SC003`：Python `subprocess` 调用中的 `shell=True`
- `SC004`：疑似关闭 TLS 证书校验
- `SC005`：`eval()` / `exec()` 动态执行调用

输出 JSON 包含被扫描文件数、规则、严重度、路径、行号、短证据、稳定指纹和人工复核提醒。

## 范围和安全边界

- 只读取本地仓库中受支持后缀且小于 1 MB 的 UTF-8 文本；默认跳过 `.git`、依赖目录、虚拟环境、构建输出和符号链接。
- 不执行目标代码，不联网，不尝试利用发现项。扫描范围由传入目录及 `--exclude` 决定。
- 规则匹配只是启发式信号，可能误报或漏报；输出不是已验证漏洞、完整审计或安全保证。对不可信仓库执行扫描时，建议在操作系统级隔离环境中运行并限制权限。
- 若报告文件含代码片段，应按敏感资料处理；提交前检查并清理报告。发现疑似凭据后应在实际系统中撤销/轮换，而不只是删除文件。

## 来源与致谢

项目方向参考 GitHub Trending（2026-12-06 观察到 Cloudflare `security-audit-skill` 周榜热度）：<https://github.com/trending?since=weekly>。上游项目说明：<https://github.com/cloudflare/security-audit-skill>。ScopeCheck 为独立原创实现，未复制上游代码、文本或视觉资产，与 Cloudflare 无隶属关系。

## 许可证

MIT，见 [LICENSE](LICENSE)。
