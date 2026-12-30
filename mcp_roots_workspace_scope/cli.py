"""CLI entrypoint for mcp-roots-workspace-scope."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import RootsScopeError, audit_roots_change_notification, audit_roots_list


def _demo_reports() -> List[Dict[str, Any]]:
    good = audit_roots_list(
        roots=[{"uri": "file:///workspace/acme-repo", "name": "Acme"}],
        allowed_workspaces=["file:///workspace/acme-repo/packages"],
    )
    bad = audit_roots_list(
        roots=[
            {"uri": "file:///home/dev/.ssh", "name": "SSH"},
            {"uri": "file://fileserver/share/repo", "name": "UNC"},
            {"uri": "file:///workspace/a/../b", "name": "Traversal"},
        ],
        allowed_workspaces=["file:///workspace/safe"],
    )
    return [good.to_dict(), bad.to_dict()]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcp-roots-workspace-scope",
        description="Validate MCP roots/list boundaries, block escapes, and compute workspace intersection masks.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in valid and unsafe roots demos")
    parser.add_argument("--input", type=str, help="Path to JSON roots audit payload")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    if args.demo:
        reports = _demo_reports()
        if args.json:
            print(json.dumps({"demo": True, "reports": reports}, indent=2))
        else:
            for idx, rep in enumerate(reports, start=1):
                print(
                    f"demo[{idx}] valid={rep['valid']} mask={rep['intersection_paths']} "
                    f"findings={len(rep['findings'])}"
                )
        return 0

    if not args.input:
        parser.error("Provide --input <path> or --demo")

    try:
        data = json.loads(Path(args.input).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise RootsScopeError("input JSON must be an object")
        if "previous_roots" in data:
            report = audit_roots_change_notification(
                data["previous_roots"],
                data.get("roots", []),
                list_changed_capability=bool(data.get("list_changed_capability", False)),
                allowed_workspaces=data.get("allowed_workspaces"),
                allow_scope_expansion=bool(data.get("allow_scope_expansion", False)),
            )
        else:
            report = audit_roots_list(
                data.get("roots", []),
                allowed_workspaces=data.get("allowed_workspaces"),
            )
    except (OSError, json.JSONDecodeError, RootsScopeError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"valid={report.valid} intersection={report.intersection_paths} findings={len(report.findings)}")
        for f in report.findings:
            print(f"[{f.severity}] {f.code} ({f.target}): {f.message}")
    return 0 if report.valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
