import argparse
import sys
from pathlib import Path

from auditor.differ import compute_diff
from auditor.loader import load_json_config
from auditor.policy import apply_policy
from auditor.reporter import (
    print_console_report,
    save_json_report,
    save_markdown_report,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Compare current network/system configuration against an approved baseline."
    )
    parser.add_argument(
        "--baseline",
        default="examples/baseline.json",
        help="Path to the approved baseline JSON file (default: examples/baseline.json)",
    )
    parser.add_argument(
        "--current",
        default="examples/current.json",
        help="Path to the current JSON file to audit (default: examples/current.json)",
    )
    parser.add_argument(
        "--json-out",
        help="Optional path to save audit report as JSON",
    )
    parser.add_argument(
        "--md-out",
        help="Optional path to save audit report as Markdown",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 if any drift is detected",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()

    try:
        baseline = load_json_config(args.baseline)
        current = load_json_config(args.current)
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"Hata: {exc}", file=sys.stderr)
        return 2

    diff = compute_diff(baseline, current)
    audit_result = apply_policy(diff)
    device_name = str(
        current.get("device_name") or baseline.get("device_name") or "unknown-device"
    )

    print_console_report(device_name, args.baseline, args.current, audit_result)

    if args.json_out:
        saved_json = save_json_report(
            args.json_out,
            {
                "device_name": device_name,
                "baseline": args.baseline,
                "current": args.current,
                "diff": diff,
                "audit": audit_result,
            },
        )
        if saved_json:
            print(f"JSON rapor kaydedildi: {saved_json}")

    if args.md_out:
        saved_md = save_markdown_report(args.md_out, device_name, audit_result)
        if saved_md:
            print(f"Markdown rapor kaydedildi: {saved_md}")

    if args.strict and audit_result["findings"]:
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())