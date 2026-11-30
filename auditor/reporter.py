import json
from pathlib import Path
from typing import Any


def print_console_report(
    device_name: str,
    baseline_path: str,
    current_path: str,
    audit_result: dict[str, Any],
) -> None:
    counts = audit_result["counts"]
    findings = audit_result["findings"]

    print("=" * 64)
    print("CONFIG DRIFT & BASELINE AUDIT REPORT")
    print("=" * 64)
    print(f"Device       : {device_name}")
    print(f"Baseline     : {baseline_path}")
    print(f"Current      : {current_path}")
    print(f"Status       : {audit_result['overall_status']}")
    print(f"Risk Score   : {audit_result['total_risk_score']}")
    print(
        "Severities   : "
        f"CRITICAL={counts['CRITICAL']} | "
        f"HIGH={counts['HIGH']} | "
        f"MEDIUM={counts['MEDIUM']} | "
        f"LOW={counts['LOW']}"
    )
    print("-" * 64)

    if not findings:
        print("Hiçbir yapılandırma sapması tespit edilmedi.")
        print("=" * 64)
        return

    for idx, item in enumerate(findings, start=1):
        print(
            f"[{idx}] [{item['severity']}] (Score: {item['score']}) "
            f"{item['path']} ({item['change_type'].upper()})"
        )
        print(f"    Reason : {item['reason']}")
        if item["change_type"] == "changed":
            print(f"    Old    : {item.get('old')}")
            print(f"    New    : {item.get('new')}")
        else:
            print(f"    Value  : {item.get('value')}")

    print("=" * 64)


def save_json_report(output_path: str | Path, payload: dict[str, Any]) -> Path | None:
    path = Path(output_path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
        return path
    except OSError as exc:
        print(f"[Hata] JSON raporu kaydedilemedi: {exc}")
        return None


def save_markdown_report(
    output_path: str | Path,
    device_name: str,
    audit_result: dict[str, Any],
) -> Path | None:
    path = Path(output_path)
    counts = audit_result["counts"]
    findings = audit_result["findings"]

    lines = [
        "# Config Drift Audit Report",
        "",
        f"- **Device:** `{device_name}`",
        f"- **Status:** **{audit_result['overall_status']}**",
        f"- **Total Risk Score:** `{audit_result['total_risk_score']}`",
        f"- **Counts:** CRITICAL `{counts['CRITICAL']}`, HIGH `{counts['HIGH']}`, "
        f"MEDIUM `{counts['MEDIUM']}`, LOW `{counts['LOW']}`",
        "",
        "## Findings",
        "",
    ]

    if not findings:
        lines.append("No configuration drift detected.")
    else:
        for item in findings:
            lines.append(
                f"### [{item['severity']}] `{item['path']}` "
                f"(`{item['change_type']}`, score: `{item['score']}`)"
            )
            lines.append(f"- **Reason:** {item['reason']}")
            if item["change_type"] == "changed":
                lines.append(f"- **Old:** `{item.get('old')}`")
                lines.append(f"- **New:** `{item.get('new')}`")
            else:
                lines.append(f"- **Value:** `{item.get('value')}`")
            lines.append("")

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as f:
            f.write("\n".join(lines).strip() + "\n")
        return path
    except OSError as exc:
        print(f"[Hata] Markdown raporu kaydedilemedi: {exc}")
        return None