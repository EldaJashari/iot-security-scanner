"""Streamlit dashboard for viewing generated IoT security scan reports."""

import json
import sys
from pathlib import Path

import altair as alt
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dashboard.theme import COLORS, apply_theme, metric_card
from scanner import device_availability
from scanner import network_topology
from scanner import time_utils
from scanner import docker_launcher
from main import ScanAlreadyRunningError, run_scan

REPORTS_DIR = ROOT / "reports"
PAGES = (
    "Dashboard",
    "Device Inventory",
    "Device Availability",
    "Network Topology",
    "Security Findings",
    "Scan History",
    "Security Baseline",
    "CVE Mapping",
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
    reports.sort(key=lambda report: time_utils.timestamp_sort_key(report.get("report_generated_at")), reverse=True)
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
    timestamp = _format_timestamp(report.get("report_generated_at"))
    scan_id = str(report.get("scan_id", "No scan ID"))
    return f"{timestamp} | {scan_id[:8]}"


def _format_timestamp(value) -> str:
    return time_utils.format_local_timestamp(value)


def _public_report(report: dict) -> dict:
    return {key: value for key, value in report.items() if key != "_source_path"}


def _show_table(
    rows: list[dict],
    empty_message: str = "No data is available for this selection.",
    numeric_columns: tuple[str, ...] = (),
) -> None:
    if rows:
        safe_rows = [
            {
                key: json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list)) else value
                for key, value in row.items()
            }
            for row in rows
        ]
        column_config = {
            name: st.column_config.NumberColumn(name, format="%d", width="small")
            for name in numeric_columns
        }
        st.dataframe(
            safe_rows,
            column_config=column_config,
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info(empty_message)


def _severity_rows(report: dict) -> list[dict]:
    summary = _summary(report)
    return [{"Severity": level, "Findings": int(summary.get(level, 0) or 0)} for level in SEVERITIES]


def _run_scan(status, session_state=None, scan_callable=None, scan_mode="Ordinary network") -> None:
    state = st.session_state if session_state is None else session_state
    if scan_callable is not None:
        scanner = scan_callable
    elif scan_mode == "IoT Lab (Docker)":
        scanner = docker_launcher.run_container_scan
    else:
        scanner = run_scan
    if state.get("scan_in_progress"):
        return
    state["scan_in_progress"] = True
    # A failed run must never leave a previous success looking current.
    state.pop("scan_run_result", None)
    try:
        report = scanner(progress_callback=lambda message: status.update(label=message, state="running"))
        if not isinstance(report, dict) or not report.get("scan_id") or not report.get("report_path"):
            raise RuntimeError("The scanner did not return a completed, saved report.")
        try:
            reports_root = REPORTS_DIR.resolve()
            report_path = Path(report["report_path"]).resolve()
            report_path.relative_to(reports_root)
        except (OSError, RuntimeError, TypeError, ValueError) as exc:
            raise RuntimeError("The scanner returned a report path outside the reports directory.") from exc
        try:
            with report_path.open(encoding="utf-8") as handle:
                saved_report = json.load(handle)
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"The current scan report cannot be loaded from the host: {report_path}") from exc
        if not isinstance(saved_report, dict) or saved_report.get("scan_id") != report["scan_id"]:
            raise RuntimeError("The saved report does not match the current scan ID.")
        state["scan_run_result"] = {
            "ok": True,
            "scan_id": report["scan_id"],
            "report_path": report.get("report_path"),
        }
        status.update(label="Scan completed; reports refreshed.", state="complete")
    except Exception as exc:
        message = str(exc)
        if "Nmap is not installed or not in PATH" in message:
            message = "Nmap is unavailable. Install Nmap and add it to PATH before running a scan. No report or scan history was saved."
        elif isinstance(exc, ScanAlreadyRunningError):
            message = str(exc)
        state["scan_run_result"] = {
            "ok": False,
            "stderr": message,
        }
        status.update(label="Scan failed.", state="error")
    finally:
        state["scan_in_progress"] = False


def _render_run_status() -> None:
    result = st.session_state.get("scan_run_result")
    if not result:
        return
    if result["ok"]:
        st.sidebar.success("Scan completed. Reports reloaded.")
    else:
        st.sidebar.error("Scan failed.")
        details = result.get("stderr", "")
        if details:
            with st.sidebar.expander("Scan output"):
                st.code(details)


def _render_dashboard(reports: list[dict]) -> None:
    st.title("Security Overview")
    st.caption("Local lab assessment status and recent scan activity")
    if not reports:
        st.info("No JSON scan reports were found. Run a scan to populate the dashboard.")
        return

    latest = reports[0]
    summary = _summary(latest)
    baseline_summary = _baseline(latest).get("summary", {})
    baseline_summary = baseline_summary if isinstance(baseline_summary, dict) else {}
    columns = st.columns(5)
    kpis = (
        ("Detected devices", _detected_devices(latest), "neutral"),
        ("Total findings", summary.get("total", len(_findings(latest))), "neutral"),
        ("High findings", summary.get("High", 0), "high"),
        ("Medium findings", summary.get("Medium", 0), "medium"),
        ("Low findings", summary.get("Low", 0), "low"),
    )
    for column, (label, value, tone) in zip(columns, kpis):
        column.markdown(metric_card(label, value, tone), unsafe_allow_html=True)

    offline = _offline_devices(latest)
    if offline:
        st.warning("Offline devices: " + ", ".join(str(item.get("device_name")) for item in offline)
                   + ". See Device Availability for details.")

    st.subheader("Latest baseline")
    baseline_columns = st.columns(3)
    baseline_available = bool(_baseline(latest).get("checks"))
    for column, status in zip(baseline_columns, ("PASS", "FAIL", "UNKNOWN")):
        value = baseline_summary.get(status, 0) if baseline_available else "—"
        tone = {"PASS": "pass", "FAIL": "fail", "UNKNOWN": "unknown"}[status]
        column.markdown(metric_card(status, value, tone), unsafe_allow_html=True)

    left, right = st.columns([1, 1])
    with left:
        st.subheader("Finding severity")
        # Fixed order and colours, so the chart matches the severity cards above.
        colors = [COLORS["critical"], COLORS["medium"], COLORS["low"]]
        st.altair_chart(
            alt.Chart(alt.Data(values=_severity_rows(latest))).mark_bar().encode(
                x=alt.X("Severity:N", sort=list(SEVERITIES), title=None, axis=alt.Axis(labelAngle=0)),
                y=alt.Y("Findings:Q", axis=alt.Axis(tickMinStep=1)),
                color=alt.Color("Severity:N", legend=None, scale=alt.Scale(domain=list(SEVERITIES), range=colors)),
                tooltip=["Severity:N", "Findings:Q"],
            ).properties(height=230),
            use_container_width=True,
        )
    with right:
        st.subheader("Recent scans")
        rows = []
        for report in reports[:6]:
            report_summary = _summary(report)
            rows.append({
                "Scanned at": _format_timestamp(report.get("report_generated_at")),
                "Scan": str(report.get("scan_id", "Unknown"))[:8],
                "Findings": report_summary.get("total", len(_findings(report))),
                "Devices": _detected_devices(report),
            })
        _show_table(rows, numeric_columns=("Findings", "Devices"))

    st.caption(f"Latest scan: {_report_label(latest)}  |  Full scan ID: {latest.get('scan_id', 'Unknown')}")


def _render_inventory(reports: list[dict]) -> None:
    st.title("Device Inventory")
    st.caption("Assets observed in the latest scan")
    if not reports:
        st.info("No reports are available.")
        return
    offline = _offline_devices(reports[0])
    offline_types = {item.get("device_type") for item in offline}
    # An offline device replaces its "(not detected)" placeholder row.
    devices = [item for item in _inventory(reports[0])
               if not (item.get("status") == "Not detected" and item.get("device_type") in offline_types)]
    devices += [{
        "device_name": item.get("device_name"),
        "device_type": item.get("device_type"),
        "device_id": item.get("device_id"),
        "ip_address": item.get("ip_address"),
        "port": (item.get("ports") or [None])[0],
        "service": item.get("service"),
        "status": "Offline",
    } for item in offline]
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


def _availability(report: dict) -> dict:
    value = report.get("availability", {})
    return value if isinstance(value, dict) else {}


def _offline_devices(report: dict) -> list[dict]:
    devices = _availability(report).get("devices", [])
    return [item for item in devices if isinstance(item, dict)
            and item.get("availability") == device_availability.OFFLINE] if isinstance(devices, list) else []


def _render_availability(reports: list[dict]) -> None:
    st.title("Device Availability")
    st.caption("Every known device, including devices that are currently offline")
    if not reports:
        st.info("No reports are available.")
        return
    index = st.selectbox("Report", range(len(reports)), format_func=lambda value: _report_label(reports[value]),
                         key=f"availability_report_{reports[0].get('scan_id', 'none')}")
    section = _availability(reports[index])
    if not section:
        st.info("This report was created before availability tracking was added. Run a new scan to see it.")
        return
    summary = section.get("summary", {})
    columns = st.columns(4)
    kpis = (
        ("Online", summary.get("online", 0), "pass"),
        ("Offline", summary.get("offline", 0), "fail"),
        ("Returned online", summary.get("returned_online", 0), "neutral"),
        ("Newly discovered", summary.get("newly_discovered", 0), "neutral"),
    )
    for column, (label, value, tone) in zip(columns, kpis):
        column.markdown(metric_card(label, value, tone), unsafe_allow_html=True)
    scope = "IoT Lab (Docker)" if section.get("scope") == device_availability.LAB_SCOPE else "Ordinary network"
    st.caption(f"Scan mode: {scope}  |  Compared with: "
               f"{str(section.get('compared_to_scan_id') or 'first scan in this mode')[:24]}")
    if summary.get("unknown"):
        st.warning(f"{summary['unknown']} device(s) could not be verified in this scan. "
                   "They are not counted as offline.")

    st.subheader("Devices")
    _show_table([{
        "Device": item.get("device_name"),
        "Status": item.get("availability"),
        "Change": item.get("change"),
        "IP address": item.get("ip_address"),
        "Ports": ", ".join(str(port) for port in item.get("ports") or []) or "None (MQTT client)",
        "Last seen": _format_timestamp(item.get("last_seen")),
        "Offline since": _format_timestamp(item["offline_since"]) if item.get("offline_since") else "",
        "First seen": _format_timestamp(item.get("first_seen")),
        "Reason": item.get("reason"),
    } for item in section.get("devices", []) if isinstance(item, dict)])

    st.subheader("Change history")
    events = [item for item in device_availability.availability_events(reports)
              if item.get("scope") == section.get("scope")]
    selected = st.multiselect("Changes", device_availability.EVENTS, default=device_availability.EVENTS)
    _show_table([{
        "Scanned at": _format_timestamp(item.get("timestamp")),
        "Device": item.get("device_name"),
        "Change": item.get("event"),
        "Was offline since": _format_timestamp(item["was_offline_since"]) if item.get("was_offline_since") else "",
        "IP address": (f"{item['previous_ip_address']} -> {item['ip_address']}"
                       if item.get("previous_ip_address") else item.get("ip_address")),
        "Scan": str(item.get("scan_id", "Unknown"))[:8],
    } for item in events if item["event"] in selected], empty_message="No device changes recorded yet.")


def _render_topology(reports: list[dict]) -> None:
    st.title("Network Topology")
    st.caption("How the devices communicate, based only on evidence from the scan")
    if not reports:
        st.info("No reports are available.")
        return
    index = st.selectbox("Report", range(len(reports)), format_func=lambda value: _report_label(reports[value]),
                         key=f"topology_report_{reports[0].get('scan_id', 'none')}")
    report = reports[index]
    # Older reports hold the evidence but no topology section, so build it here.
    topology = report.get("topology")
    if not isinstance(topology, dict):
        topology = network_topology.build_topology(report)
    if not topology.get("nodes"):
        st.info("This report contains no devices to draw.")
        return
    summary = topology["summary"]
    columns = st.columns(4)
    kpis = (
        ("Devices", summary["devices"], "neutral"),
        ("Confirmed links", summary["confirmed_links"], "pass"),
        ("Inferred links", summary["inferred_links"], "medium"),
        ("Devices without links", summary["devices_without_links"], "neutral"),
    )
    for column, (label, value, tone) in zip(columns, kpis):
        column.markdown(metric_card(label, value, tone), unsafe_allow_html=True)

    show = st.radio("Show links", ("All", "Confirmed only", "Inferred only"), horizontal=True)
    wanted = {"Confirmed only": network_topology.CONFIRMED, "Inferred only": network_topology.INFERRED}.get(show)
    links = [link for link in topology["links"] if wanted is None or link["status"] == wanted]
    st.image(network_topology.render_svg(topology, links), width=1120)
    st.caption("Solid line: the scan captured a message from the device through the broker. "
               "Dashed line: a device claims the connection or is a known client, but no traffic was captured.")

    st.subheader("Links and evidence")
    _show_table([{
        "From": link["source_name"],
        "To": link["target_name"],
        "Protocol": link["protocol"],
        "Status": link["status"].capitalize(),
        "Reason": " ".join(link["reasons"]),
    } for link in links], empty_message="No links match this selection.")
    if links:
        selected = st.selectbox("Inspect link evidence", range(len(links)), format_func=lambda value: (
            f"{links[value]['source_name']} -> {links[value]['target_name']} "
            f"({links[value]['protocol']}, {links[value]['status']})"))
        st.json(links[selected]["evidence"])
    if topology.get("unresolved_claims"):
        st.subheader("Claims that could not be matched")
        st.caption("A device mentioned these connections, but they are not drawn.")
        _show_table(topology["unresolved_claims"])


def _render_findings(reports: list[dict]) -> None:
    st.title("Security Findings")
    st.caption("Filter findings, inspect evidence, and review recommended remediation")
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
        for reference in finding.get("cve_references", []) or []:
            if isinstance(reference, dict) and reference.get("cve_ids"):
                confirmed = reference.get("confirmed_cve_ids", [])
                potential = reference.get("potential_cve_ids", [])
                shown = (confirmed or potential)[:8]
                st.markdown(f"**Related CVEs for {reference.get('software')}:** {len(confirmed)} confirmed, "
                            f"{len(potential)} potential (e.g. {', '.join(shown)}).  \n"
                            "See the CVE Mapping page for details.")
        with st.expander("Evidence"):
            st.json(finding.get("evidence", {}))


def _render_history(reports: list[dict]) -> None:
    st.title("Scan History")
    st.caption("Report-to-report finding and inventory changes")
    if not reports:
        st.info("No reports are available.")
        return
    rows = []
    for report in reports:
        changes = _change_detection(report)
        finding_changes = changes.get("findings", {})
        inventory_changes = changes.get("inventory", {})
        rows.append({
            "Scanned at": _format_timestamp(report.get("report_generated_at")),
            "Scan": str(report.get("scan_id", "Unknown"))[:8],
            "Compared with": str(changes.get("compared_to_scan_id") or "First scan")[:8],
            "New findings": len(finding_changes.get("new", [])),
            "Resolved findings": len(finding_changes.get("resolved", [])),
            "Persistent findings": len(finding_changes.get("persistent", [])),
            "Device changes": sum(len(inventory_changes.get(key, [])) for key in ("newly_detected", "no_longer_detected", "changed")),
        })
    _show_table(rows, numeric_columns=("New findings", "Resolved findings", "Persistent findings", "Device changes"))

    selected_index = st.selectbox("Inspect scan changes", range(len(reports)), format_func=lambda index: _report_label(reports[index]))
    changes = _change_detection(reports[selected_index])
    st.caption(
        f"Full scan ID: {reports[selected_index].get('scan_id', 'Unknown')}  |  "
        f"Compared with: {changes.get('compared_to_scan_id') or 'No previous scan'}"
    )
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
    st.caption("Configuration checks based on collected scanner evidence")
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
        tone = {"PASS": "pass", "FAIL": "fail", "UNKNOWN": "unknown"}[status]
        column.markdown(metric_card(status, summary.get(status, 0), tone), unsafe_allow_html=True)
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


CVE_STATUS_LABELS = {
    "confirmed": "Confirmed match",
    "potential": "Potential match",
    "no_reliable_match": "No reliable match",
    "not_checked": "Not checked",
}


def _cve_mapping(report: dict) -> dict:
    value = report.get("cve_mapping", {})
    return value if isinstance(value, dict) else {}


def _render_cves(reports: list[dict]) -> None:
    st.title("CVE Mapping")
    st.caption("Detected software versions matched against the NIST National Vulnerability Database")
    if not reports:
        st.info("No reports are available.")
        return
    index = st.selectbox("Report", range(len(reports)), format_func=lambda value: _report_label(reports[value]),
                         key=f"cve_report_{reports[0].get('scan_id', 'none')}")
    mapping = _cve_mapping(reports[index])
    if not mapping:
        st.info("This report was created before CVE mapping was added. Run a new scan to see CVE results.")
        return
    summary = mapping.get("summary", {}) if isinstance(mapping.get("summary"), dict) else {}
    columns = st.columns(4)
    kpis = (
        ("Software checked", summary.get("software_checked", 0), "neutral"),
        ("Confirmed CVEs", summary.get("confirmed_cves", 0), "high"),
        ("Potential CVEs", summary.get("potential_cves", 0), "medium"),
        ("No reliable match", summary.get("software_no_reliable_match", 0), "low"),
    )
    for column, (label, value, tone) in zip(columns, kpis):
        column.markdown(metric_card(label, value, tone), unsafe_allow_html=True)

    status = mapping.get("status", "unknown")
    st.caption(f"Source: {mapping.get('source', 'NVD')}  |  Status: {status}  |  "
               f"Checked at: {_format_timestamp(mapping.get('checked_at'))}")
    if status in ("not_checked", "partial", "error"):
        st.warning(mapping.get("error") or "Some software could not be checked against NVD "
                   "(no internet access or NVD unavailable). See the reason for each item below.")
    if mapping.get("note"):
        st.caption(mapping["note"])

    software = [item for item in mapping.get("software", []) if isinstance(item, dict)]
    rows = []
    for item in software:
        cves = [cve for cve in item.get("cves", []) if isinstance(cve, dict)]
        scores = [cve.get("cvss_score") for cve in cves if isinstance(cve.get("cvss_score"), (int, float))]
        rows.append({
            "Software": item.get("raw_product") or item.get("product"),
            "Version": item.get("version") or "unknown",
            "Seen on": ", ".join(f"{p.get('host')}:{p.get('port')}" for p in item.get("observed_on", [])),
            "Detected by": ", ".join(sorted({str(p.get("source")) for p in item.get("observed_on", [])})),
            "Result": CVE_STATUS_LABELS.get(item.get("status"), item.get("status")),
            "CVEs": len(cves),
            "Highest CVSS": max(scores) if scores else None,
        })
    _show_table(rows, empty_message="No software with a product name was detected in this scan.",
                numeric_columns=("CVEs",))

    for item in software:
        cves = [cve for cve in item.get("cves", []) if isinstance(cve, dict)]
        title = f"{item.get('raw_product') or item.get('product')} {item.get('version') or ''}".strip()
        with st.expander(f"{title} - {CVE_STATUS_LABELS.get(item.get('status'), item.get('status'))} ({len(cves)} CVE)"):
            st.write(item.get("reason") or "")
            if item.get("data_origin"):
                st.caption(f"Data from: {item['data_origin']}")
            if cves:
                _show_table([{
                    "CVE": cve.get("cve_id"),
                    "Match": cve.get("match"),
                    "CVSS": cve.get("cvss_score"),
                    "Severity": cve.get("severity"),
                    "Affected versions": "; ".join(cve.get("affected_versions", [])),
                    "NVD": cve.get("nvd_url"),
                } for cve in cves])
                selected = st.selectbox("Inspect CVE", range(len(cves)),
                                        format_func=lambda value, cves=cves: cves[value].get("cve_id"),
                                        key=f"cve_{index}_{title}")
                cve = cves[selected]
                st.markdown(f"**{cve.get('cve_id')}** | CVSS {cve.get('cvss_version') or ''} "
                            f"{cve.get('cvss_score') or 'n/a'} {cve.get('severity') or ''}")
                st.write(cve.get("description") or "No description in NVD.")
                links = [cve.get("nvd_url")] + list(cve.get("references", []))
                st.markdown("\n".join(f"- {link}" for link in links if link))


def _render_reports(reports: list[dict]) -> None:
    st.title("Reports")
    st.caption("Browse and download saved JSON assessment reports")
    if not reports:
        st.info("No JSON reports were found in the reports directory.")
        return
    index = st.selectbox("Select report", range(len(reports)), format_func=lambda value: _report_label(reports[value]))
    report = reports[index]
    st.caption(f"Full scan ID: {report.get('scan_id', 'Unknown')}")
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
    apply_theme()

    with st.sidebar:
        st.title("IoT Security Scanner")
        st.caption("LOCAL LAB | SECURITY MONITORING")
        page = st.radio("Navigation", PAGES, label_visibility="collapsed")
        scan_mode = st.selectbox("Scan mode", ("Ordinary network", "IoT Lab (Docker)"))
        if st.button("Run new scan", type="primary", use_container_width=True, disabled=st.session_state.get("scan_in_progress", False)):
            with st.status("Starting scan...", expanded=True) as status:
                _run_scan(status, scan_mode=scan_mode)
            st.rerun()
        _render_run_status()

    reports, invalid_count = load_reports()
    if invalid_count:
        st.warning(f"Skipped {invalid_count} unreadable or invalid JSON report(s).")

    renderers = {
        "Dashboard": _render_dashboard,
        "Device Inventory": _render_inventory,
        "Device Availability": _render_availability,
        "Network Topology": _render_topology,
        "Security Findings": _render_findings,
        "Scan History": _render_history,
        "Security Baseline": _render_baseline,
        "CVE Mapping": _render_cves,
        "Reports": _render_reports,
    }
    renderers[page](reports)


if __name__ == "__main__":
    main()
