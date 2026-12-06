from __future__ import annotations
import argparse
import json
import sys
from .scanner import scan


def main() -> None:
    parser = argparse.ArgumentParser(prog="scopecheck", description="离线、范围优先的仓库静态安全检查")
    parser.add_argument("path", nargs="?", default=".", help="本地代码目录（默认当前目录）")
    parser.add_argument("--exclude", action="append", default=[], metavar="DIR", help="排除相对目录，可重复指定")
    parser.add_argument("--output", "-o", help="JSON 报告路径（默认输出到标准输出）")
    args = parser.parse_args()
    try:
        report = scan(args.path, args.exclude)
        serialized = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(serialized)
        else:
            sys.stdout.write(serialized)
        sys.exit(1 if report["findings"] else 0)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

if __name__ == "__main__":
    main()
