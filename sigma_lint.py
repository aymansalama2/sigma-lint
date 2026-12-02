"""Lint a practical JSON representation of a Sigma rule."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

ID_RE = re.compile(r"^[0-9a-fA-F-]{20,}$")
SEVERITIES = {"informational", "low", "medium", "high", "critical"}


def issue(code: str, severity: str, message: str) -> dict[str, str]:
    return {"code": code, "severity": severity, "message": message}


def lint_rule(rule: dict) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    if not isinstance(rule, dict):
        return [issue("RULE-TYPE", "error", "rule must be a JSON object")]
    for field in ("title", "id", "status", "description", "logsource", "detection"):
        if not rule.get(field):
            findings.append(issue("REQUIRED-FIELD", "error", f"missing required field: {field}"))
    if rule.get("id") and not ID_RE.fullmatch(str(rule["id"])):
        findings.append(issue("ID-FORMAT", "warning", "id should be a UUID-like stable identifier"))
    if rule.get("level") and str(rule["level"]).lower() not in SEVERITIES:
        findings.append(issue("LEVEL-VALUE", "warning", "level is not a common Sigma severity"))
    logsource = rule.get("logsource")
    if logsource and isinstance(logsource, dict) and not any(logsource.get(key) for key in ("product", "service", "category")):
        findings.append(issue("LOGSOURCE-EMPTY", "error", "logsource should identify a product, service, or category"))
    detection = rule.get("detection")
    if detection and isinstance(detection, dict):
        selections = [key for key in detection if key != "condition"]
        if not selections:
            findings.append(issue("DETECTION-EMPTY", "error", "detection needs at least one selection"))
        condition = detection.get("condition")
        if not isinstance(condition, str) or not condition.strip():
            findings.append(issue("CONDITION-MISSING", "error", "detection.condition must be a non-empty string"))
        elif not any(name in condition for name in selections):
            findings.append(issue("CONDITION-ORPHAN", "warning", "condition does not reference a selection name"))
        for name in selections:
            if not isinstance(detection[name], (dict, list)):
                findings.append(issue("SELECTION-TYPE", "error", f"selection {name} must be an object or list"))
    elif detection:
        findings.append(issue("DETECTION-TYPE", "error", "detection must be an object"))
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    rule = json.loads(args.path.read_text(encoding="utf-8"))
    findings = lint_rule(rule)
    print(json.dumps({"valid": not any(item["severity"] == "error" for item in findings), "findings": findings}, indent=2))
    return 1 if any(item["severity"] == "error" for item in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
