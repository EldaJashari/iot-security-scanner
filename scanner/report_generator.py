"""Report Generator.

Builds JSON reports from classified findings and saves them to
reports/generated/. Every finding entry includes the timestamp, device,
finding, severity and recommendation.
"""

import json
import hashlib
import uuid
from datetime import datetime, timezone
from pathlib import Path

from scanner import risk_analyzer

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT_DIR = ROOT / "reports" / "generated"
SCHEMA_VERSION = "1.0"


def _finding_id(device: str, finding: dict) -> str:
    """Build a stable identifier from the finding type and its asset/location."""
    identity = {
        "type": finding.get("type") or "unknown",
        "asset": finding.get("target") or finding.get("device") or device,
        "endpoint": finding.get("endpoint"),
        "topic": finding.get("topic"),
    }
    canonical = json.dumps(identity, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    return f"finding-{digest}"


def _finding_entry(device: str, finding: dict, timestamp: str) -> dict:
    entry = {
        "finding_id": _finding_id(device, finding),
        "timestamp": timestamp,
        "device": device,
        "finding": finding.get("title") or finding.get("type"),
        "type": finding.get("type"),
        "severity": finding.get("severity"),
        "recommendation": finding.get("recommendation"),
        "detail": finding.get("detail"),
    }
    for key in ("topic", "endpoint", "target", "evidence", "impact", "severity_reasoning"):
        if finding.get(key) is not None:
            entry[key] = finding[key]
    return entry


def generate_report(
    device: str,
    findings: list[dict],
    scan_metadata: dict | None = None,
    inventory: dict | list | None = None,
    evidence: dict | None = None,
    baseline: dict | None = None,
) -> dict:
    """Build a report dictionary.

    findings should already be classified by risk_analyzer; any that are
    not are classified here so every entry has a severity.
    """
    timestamp = datetime.now(timezone.utc).isoformat()
    classified = [f if "severity" in f else risk_analyzer.classify_finding(f) for f in findings]
    return {
        "schema_version": SCHEMA_VERSION,
        "scan_id": str(uuid.uuid4()),
        "report_generated_at": timestamp,
        "device": device,
        "scan_metadata": scan_metadata or {},
        "inventory": inventory if inventory is not None else {},
        "evidence": evidence if isinstance(evidence, dict) else {},
        "baseline": baseline if isinstance(baseline, dict) else {},
        "summary": risk_analyzer.summarize(classified),
        "findings": [_finding_entry(device, f, timestamp) for f in classified],
    }


def save_report(report: dict, output_dir: Path | str | None = None, filename: str | None = None) -> Path:
    """Write the report as JSON and return the file path."""
    out_dir = Path(output_dir) if output_dir else DEFAULT_OUTPUT_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    if filename is None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safe_device = "".join(c if c.isalnum() else "_" for c in report.get("device", "device"))
        safe_device = "_".join(part for part in safe_device.split("_") if part)[:40]
        filename = f"scan_{safe_device}_{stamp}.json"
    path = out_dir / filename
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)
    return path


def load_report(path: Path | str) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)
