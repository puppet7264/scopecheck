"""A conservative, offline scanner. It never executes scanned files."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Iterable

MAX_FILE_BYTES = 1_000_000
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "vendor", ".venv", "venv", "__pycache__", "dist", "build"}
TEXT_SUFFIXES = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".java", ".rb", ".php", ".env", ".yaml", ".yml", ".toml", ".ini", ".json", ".sh", ".rs", ".sql", ".conf", ".properties"}

RULES: tuple[tuple[str, str, str, re.Pattern[str]], ...] = (
    ("SC001", "high", "疑似明文凭据赋值", re.compile(r"(?i)\b(?:api[_-]?key|access[_-]?token|secret|password)\b\s*[:=]\s*['\"](?!\s*(?:$|<|\{|\$|your|example|changeme|placeholder))[^'\"]{8,}['\"]")),
    ("SC002", "critical", "发现 PEM 私钥标记", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("SC003", "medium", "Python subprocess 使用 shell=True", re.compile(r"\bsubprocess\.(?:run|Popen|call|check_call|check_output)\s*\([^\n]{0,300}\bshell\s*=\s*True")),
    ("SC004", "high", "疑似关闭 TLS 证书校验", re.compile(r"(?i)(?:verify\s*=\s*False|CERT_NONE|rejectUnauthorized\s*:\s*false)")),
    ("SC005", "medium", "调用动态代码执行函数", re.compile(r"\b(?:eval|exec)\s*\(")),
)


def _iter_files(root: Path, excluded: set[str]) -> Iterable[Path]:
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        try:
            rel = path.relative_to(root)
        except ValueError:
            continue
        if any(part in SKIP_DIRS or part in excluded for part in rel.parts[:-1]):
            continue
        if path.suffix.lower() not in TEXT_SUFFIXES and path.name not in {"Dockerfile", "Makefile"}:
            continue
        try:
            if path.stat().st_size <= MAX_FILE_BYTES:
                yield path
        except OSError:
            continue


def scan(root: str | Path, exclude: Iterable[str] = ()) -> dict:
    """Scan a local repository and return a stable JSON-serializable report."""
    base = Path(root).expanduser().resolve(strict=True)
    if not base.is_dir():
        raise ValueError("扫描目标必须是目录")
    excluded = {item.strip("/") for item in exclude if item.strip("/")}
    findings: list[dict] = []
    scanned = 0
    for path in _iter_files(base, excluded):
        try:
            raw = path.read_bytes()
            text = raw.decode("utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        scanned += 1
        rel = path.relative_to(base).as_posix()
        for line_no, line in enumerate(text.splitlines(), 1):
            for rule_id, severity, title, pattern in RULES:
                match = pattern.search(line)
                if not match:
                    continue
                # Avoid reporting a rule definition or explanatory documentation.
                if path.name == "scanner.py" and "re.compile" in line:
                    continue
                if path.name == "test_scanner.py":
                    continue
                # Keep evidence small and avoid echoing likely credential values.
                excerpt = line.strip()[:240]
                if rule_id in {"SC001", "SC002"}:
                    excerpt = pattern.sub("[已遮蔽的疑似敏感值]", excerpt)
                fingerprint = hashlib.sha256(f"{rule_id}:{rel}:{line_no}:{line}".encode()).hexdigest()[:16]
                findings.append({
                    "id": fingerprint,
                    "rule": rule_id,
                    "severity": severity,
                    "title": title,
                    "path": rel,
                    "line": line_no,
                    "evidence": excerpt,
                    "confidence": "heuristic",
                    "review_note": "静态规则命中；请人工确认上下文，不代表已验证漏洞。",
                })
    return {
        "schema_version": "1.0",
        "tool": "ScopeCheck",
        "root": str(base),
        "mode": "offline-static-heuristics",
        "files_scanned": scanned,
        "findings": findings,
        "limitations": [
            "仅检查受支持后缀且小于 1 MB 的 UTF-8 文件。",
            "规则可能误报或漏报；结果未经利用验证，不是安全认证。",
            "不会运行目标代码或联网；扫描结果不应作为唯一安全依据。",
        ],
    }
