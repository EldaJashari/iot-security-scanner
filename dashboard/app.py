"""Streamlit dashboard for viewing generated IoT security scan reports."""

import json
import subprocess
import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
REPORTS_DIR = ROOT / "reports"
MAIN_SCRIPT = ROOT / "main.py"
PAGES = (
    "Dashboard",
    "Device Inventory",
    "Security Findings",
    "Scan History",
    "Security Baseline",
    "Reports",
)
SEVERITIES = ("High", "Medium", "Low")


def load_reports(reports_dir: Path = REPORTS_DIR) -> tuple[list[dict], int]:
    """Load JSON reports dynamically and deduplicate generated/history copies."""
    unique = {}
    invalid_count = 0
    if not reports_dir.exists():
        return [], invalid_count

    for path in reports_dir.rglob("*.json"):
        try:
            with path.open(encoding="utf-8") as handle:
                report = json.load(handle)
        except (OSError, json.JSONDecodeError):
            invalid_count += 1
            continue
        if not isinstance(report, dict):
            invalid_count += 1
            continue

        report["_source_path"] = str(path)
        scan_id = report.get("scan_id")
        key = f"scan:{scan_id}" if scan_id else f"path:{path.relative_to(reports_dir)}"
        # The history copy contains the same report plus its comparison data.
        priority = 1 if path.parent.name == "history" else 0
        old = unique.get(key)
        if old is None or priority > old[0]:
            unique[key] = (priority, report)

    reports = [entry[1] for entry in unique.values()]
    reports.sort(key=lambda report: str(report.get("report_generated_at", "")), reverse=True)
    return reports, invalid_count


def _inventory(report: dict) -> list[dict]:
    value = report.get("inventory", {})
    if isinstance(value, dict):
        value = value.get("devices", [])
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _findings(report: dict) -> list[dict]:
    value = report.get("findings", [])
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _summary(report: dict) -> dict:
    value = report.get("summary", {})
    return value if isinstance(value, dict) else {}


def _baseline(report: dict) -> dict:
    value = report.get("baseline", {})
    return value if isinstance(value, dict) else {}


def _change_detection(report: dict) -> dict:
    value = report.get("change_detection", {})
    return value if isinstance(value, dict) else {}


def _detected_devices(report: dict) -> int:
    inventory = report.get("inventory", {})
    if isinstance(inventory, dict) and isinstance(inventory.get("detected_devices"), int):
        return inventory["detected_devices"]
    return sum(
        device.get("status") not in (None, "Not detected", "Unavailable", "Unknown")
        for device in _inventory(report)
    )


def _report_label(report: dict) -> str:
    timestamp = report.get("report_generated_at", "Unknown time")
    scan_id = report.get("scan_id", "No scan ID")
    return f"{timestamp} | {scan_id}"


def _public_report(report: dict) -> dict:
    return {key: value for key, value in report.items() if key != "_source_path"}


def _show_table(rows: list[dict], empty_message: str = "No data is available for this selection.") -> None:
    if rows:
        safe_rows = [
            {
                key: json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list)) else value
                for key, value in row.items()
            }
            for row in rows
        ]
        st.dataframe(safe_rows, use_container_width=True, hide_index=True)
    else:
        st.info(empty_message)


def _severity_rows(report: dict) -> list[dict]:
    summary = _summary(report)
    return [{"Severity": level, "Findings": int(summary.get(level, 0) or 0)} for level in SEVERITIES]


def _run_scan() -> None:
    try:
        result = subprocess.run(
            [sys.executable, str(MAIN_SCRIPT)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
        st.session_state["scan_run_result"] = {
            "ok": result.returncode == 0,
            "returncode": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
        }
    except subprocess.TimeoutExpired as exc:
        st.session_state["scan_run_result"] = {
            "ok": False,
            "returncode": None,
            "stdout": exc.stdout or "",
            "stderr": "The scan exceeded the five-minute dashboard timeout.",
        }
    except OSError as exc:
        st.session_state["scan_run_result"] = {
            "ok": False,
            "returncode": None,
            "stdout": "",
            "stderr": str(exc),
        }
    st.rerun()


def _render_run_status() -> None:
    result = st.session_state.get("scan_run_result")
    if not result:
        return
    if result["ok"]:
        st.sidebar.success("Scan completed. Reports reloaded.")
    else:
        st.sidebar.error(f"Scan failed (return code: {result['returncode']}).")
        details = "\n".join(part for part in (result.get("stderr"), result.get("stdout")) if part)
        if details:
            with st.sidebar.expander("Scan output"):
                st.code(details)


def _render_dashboard(reports: list[dict]) -> None:
    st.title("Security Overview")
    if not reports:
        st.info("No JSON scan reports were found. Run a scan to populate the dashboard.")
        return

    latest = reports[0]
    summary = _summary(latest)
    baseline_summary = _baseline(latest).get("summary", {})
    baseline_summary = baseline_summary if isinstance(baseline_summary, dict) else {}
    columns = st.columns(4)
    columns[0].metric("Detected devices", _detected_devices(latest))
    columns[1].metric("Total findings", summary.get("total", len(_findings(latest))))
    columns[2].metric("High findings", summary.get("High", 0))
    columns[3].metric("Medium findings", summary.get("Medium", 0))

    st.subheader("Latest baseline")
    baseline_columns = st.columns(3)
    baseline_available = bool(_baseline(latest).get("checks"))
    for column, status in zip(baseline_columns, ("PASS", "FAIL", "UNKNOWN")):
        value = baseline_summary.get(status, 0) if baseline_available else "—"
        column.metric(status, value)

    left, right = st.columns([1, 1])
    with left:
        st.subheader("Finding severity")
        st.bar_chart(_severity_rows(latest), x="Severity", y="Findings", height=240)
    with right:
        st.subheader("Recent scans")
        rows = []
        for report in reports[:6]:
            report_summary = _summary(report)
            rows.append({
                "Scanned at": report.get("report_generated_at", "Unknown"),
                "Scan ID": report.get("scan_id", "Unknown"),
                "Findings": report_summary.get("total", len(_findings(report))),
                "Devices": _detected_devices(report),
            })
        _show_table(rows)

    st.caption(f"Latest scan: {_report_label(latest)}")


def _render_inventory(reports: list[dict]) -> None:
    st.title("Device Inventory")
    if not reports:
        st.info("No reports are available.")
        return
    devices = _inventory(reports[0])
    if not devices:
        st.info("The latest report contains no inventory records.")
        return

    types = sorted({str(item.get("device_type", "Unknown")) for item in devices})
    statuses = sorted({str(item.get("status", "Unknown")) for item in devices})
    type_filter = st.multiselect("Device type", types, default=types)
    status_filter = st.multiselect("Status", statuses, default=statuses)
    rows = [
        item for item in devices
        if str(item.get("device_type", "Unknown")) in type_filter
        and str(item.get("status", "Unknown")) in status_filter
    ]
    _show_table(rows)
    st.caption(f"Inventory from scan {_report_label(reports[0])}")


def _render_findings(reports: list[dict]) -> None:
    st.title("Security Findings")
    if not reports:
        st.info("No reports are available.")
        return
    selected_index = st.selectbox("Report", range(len(reports)), format_func=lambda index: _report_label(reports[index]))
    all_findings = _findings(reports[selected_index])
    severities = sorted({str(item.get("severity", "Unknown")) for item in all_findings})
    devices = sorted({str(item.get("target") or item.get("device", "Unknown")) for item in all_findings})
    types = sorted({str(item.get("type", "Unknown")) for item in all_findings})
    col1, col2, col3 = st.columns(3)
    with col1:
        severity_filter = st.multiselect("Severity", severities, default=severities)
    with col2:
        device_filter = st.multiselect("Device", devices, default=devices)
    with col3:
        type_filter = st.multiselect("Finding type", types, default=types)
    visible = [
        item for item in all_findings
        if str(item.get("severity", "Unknown")) in severity_filter
        and str(item.get("target") or item.get("device", "Unknown")) in device_filter
        and str(item.get("type", "Unknown")) in type_filter
    ]
    _show_table(visible)
    if visible:
        selected = st.selectbox(
            "Inspect finding",
            range(len(visible)),
            format_func=lambda index: f"{visible[index].get('severity', 'Unknown')} | {visible[index].get('finding', visible[index].get('type', 'Finding'))}",
        )
        finding = visible[selected]
        st.subheader(finding.get("finding", finding.get("type", "Finding")))
        st.write(finding.get("detail") or "No additional detail was recorded.")
        st.markdown(f"**Recommendation:** {finding.get('recommendation') or 'No recommendation recorded.'}")
        with st.expander("Evidence"):
            st.json(finding.get("evidence", {}))


def _render_history(reports: list[dict]) -> None:
    st.title("Scan History")
    if not reports:
        st.info("No reports are available.")
        return
    rows = []
    for report in reports:
        changes = _change_detection(report)
        finding_changes = changes.get("findings", {})
        inventory_changes = changes.get("inventory", {})
        rows.append({
            "Scanned at": report.get("report_generated_at", "Unknown"),
            "Scan ID": report.get("scan_id", "Unknown"),
            "Compared with": changes.get("compared_to_scan_id") or "First scan",
            "New findings": len(finding_changes.get("new", [])),
            "Resolved findings": len(finding_changes.get("resolved", [])),
            "Persistent findings": len(finding_changes.get("persistent", [])),
            "Device changes": sum(len(inventory_changes.get(key, [])) for key in ("newly_detected", "no_longer_detected", "changed")),
        })
    _show_table(rows)

    selected_index = st.selectbox("Inspect scan changes", range(len(reports)), format_func=lambda index: _report_label(reports[index]))
    changes = _change_detection(reports[selected_index])
    if not changes:
        st.info("This report does not contain change-detection data.")
        return
    finding_changes = changes.get("findings", {})
    inventory_changes = changes.get("inventory", {})
    st.subheader("Finding changes")
    for key, label in (("new", "New"), ("resolved", "Resolved"), ("persistent", "Persistent"), ("unknown", "Unknown")):
        with st.expander(f"{label} findings ({len(finding_changes.get(key, []))})"):
            _show_table(finding_changes.get(key, []))
    st.subheader("Device changes")
    for key, label in (("newly_detected", "Newly detected"), ("no_longer_detected", "No longer detected"), ("changed", "Changed"), ("unknown", "Unknown")):
        with st.expander(f"{label} ({len(inventory_changes.get(key, []))})"):
            _show_table(inventory_changes.get(key, []))


def _render_baseline(reports: list[dict]) -> None:
    st.title("Security Baseline")
    if not reports:
        st.info("No reports are available.")
        return
    report = reports[0]
    baseline = _baseline(report)
    checks = baseline.get("checks", [])
    if not isinstance(checks, list) or not checks:
        st.info("The latest report does not contain baseline results.")
        return
    summary = baseline.get("summary", {})
    columns = st.columns(3)
    for column, status in zip(columns, ("PASS", "FAIL", "UNKNOWN")):
        column.metric(status, summary.get(status, 0))
    statuses = sorted({str(item.get("status", "UNKNOWN")) for item in checks if isinstance(item, dict)})
    categories = sorted({str(item.get("category", "Unknown")) for item in checks if isinstance(item, dict)})
    left, right = st.columns(2)
    with left:
        status_filter = st.multiselect("Status", statuses, default=statuses)
    with right:
        category_filter = st.multiselect("Category", categories, default=categories)
    visible = [
        item for item in checks if isinstance(item, dict)
        and item.get("status", "UNKNOWN") in status_filter
        and item.get("category", "Unknown") in category_filter
    ]
    _show_table(visible)
    if visible:
        selected = st.selectbox(
            "Inspect baseline check",
            range(len(visible)),
            format_func=lambda index: f"{visible[index].get('status')} | {visible[index].get('description')}",
        )
        check = visible[selected]
        st.markdown(f"**Recommendation:** {check.get('recommendation') or 'No recommendation recorded.'}")
        with st.expander("Evidence"):
            st.json(check.get("evidence", {}))


def _render_reports(reports: list[dict]) -> None:
    st.title("Reports")
    if not reports:
        st.info("No JSON reports were found in the reports directory.")
        return
    index = st.selectbox("Select report", range(len(reports)), format_func=lambda value: _report_label(reports[value]))
    report = reports[index]
    filename_id = "".join(
        character if character.isalnum() or character in "-_" else "_"
        for character in str(report.get("scan_id", "scan-report"))
    )
    st.download_button(
        "Download JSON report",
        data=json.dumps(_public_report(report), indent=2, ensure_ascii=False),
        file_name=f"{filename_id}.json",
        mime="application/json",
    )
    st.caption(f"Source: {report.get('_source_path', 'unknown')}")
    with st.expander("View complete JSON report"):
        st.json(_public_report(report))


def main() -> None:
    st.set_page_config(page_title="IoT Security Scanner", layout="wide", initial_sidebar_state="expanded")
    st.markdown(
        """
        <style>
        .stApp { background: #f7f8fa; color: #17212b; }
        [data-testid="stSidebar"] { background: #eef1f4; border-right: 1px solid #d8dee5; }
        [data-testid="stMetric"] { background: #ffffff; border: 1px solid #dce2e8; padding: 0.8rem 1rem; border-radius: 0.35rem; }
        h1, h2, h3 { color: #17212b; }
        </style>
        """,
        unsafe_allow_html=True,
    )

    with st.sidebar:
        st.title("IoT Security Scanner")
        page = st.radio("Navigation", PAGES, label_visibility="collapsed")
        st.divider()
        if st.button("Run new scan", type="primary", use_container_width=True):
            with st.spinner("Running the existing local scanner..."):
                _run_scan()
        _render_run_status()

    reports, invalid_count = load_reports()
    if invalid_count:
        st.warning(f"Skipped {invalid_count} unreadable or invalid JSON report(s).")

    renderers = {
        "Dashboard": _render_dashboard,
        "Device Inventory": _render_inventory,
        "Security Findings": _render_findings,
        "Scan History": _render_history,
        "Security Baseline": _render_baseline,
        "Reports": _render_reports,
    }
    renderers[page](reports)


if __name__ == "__main__":
    main()
