"""Risk Analyzer.

Classifies scanner findings as Low, Medium or High and attaches a
mitigation recommendation.

Severity is decided from two things:
  1. impact  - what an attacker could do with the weakness (1 = low, 3 = high)
  2. evidence - whether the scanner proved it (confirmed) or only saw signs of it

A confirmed finding keeps its impact level. A finding that was only
indicated (for example a publish that got a PUBACK but whose delivery could
not be verified) is lowered by one level. Some findings are raised by one
level when the evidence shows real data was exposed.

Works with findings from mqtt_scanner.py and http_scanner.py.
"""

LOW = "Low"
MEDIUM = "Medium"
HIGH = "High"

LEVELS = [LOW, MEDIUM, HIGH]

RULES = {
    # ---- MQTT ----
    "mqtt_anonymous_connection": {
        "impact": 2,
        "title": "Anonymous MQTT connections allowed",
        "impact_description": "Anyone who can reach the broker can connect without credentials.",
        "recommendation": (
            "Set 'allow_anonymous false' in mosquitto.conf and require a username and "
            "password (password_file) or client certificates."
        ),
    },
    "mqtt_anonymous_subscribe": {
        "impact": 2,
        "title": "Anonymous subscribe to a lab topic",
        "impact_description": "Unauthenticated clients can read device telemetry on this topic.",
        "recommendation": (
            "Require authentication and add an ACL file (acl_file) so that only authorized "
            "users can read this topic."
        ),
    },
    "mqtt_anonymous_publish": {
        "impact": 3,
        "title": "Anonymous publish to a lab topic",
        "impact_description": (
            "Unauthenticated clients can inject fake data or commands that devices and "
            "dashboards will trust."
        ),
        "recommendation": (
            "Disable anonymous access and use ACLs to give write access only to the device "
            "that owns the topic (e.g. 'topic write iot/sensor/data' for the sensor user)."
        ),
    },
    "mqtt_wildcard_subscribe": {
        "impact": 3,
        "title": "Wildcard subscription to all topics",
        "impact_description": "A single anonymous client can read all traffic on the broker.",
        "recommendation": (
            "Deny '#' and other broad wildcards in the ACL file and grant read access per topic."
        ),
    },
    "mqtt_sys_info_disclosure": {
        "impact": 1,
        "title": "Broker version disclosed through $SYS",
        "impact_description": "Version information helps an attacker look up known vulnerabilities.",
        "recommendation": (
            "Restrict read access to '$SYS/#' in the ACL file and keep Mosquitto up to date."
        ),
    },
    "mqtt_no_tls": {
        "impact": 2,
        "title": "MQTT traffic is not encrypted",
        "impact_description": "Credentials and payloads travel in plaintext and can be sniffed.",
        "recommendation": (
            "Add a TLS listener on port 8883 (cafile, certfile, keyfile) and disable the "
            "plaintext listener outside the isolated lab."
        ),
    },
    # ---- HTTP (from http_scanner.py) ----
    "unauthenticated_sensitive_endpoint": {
        "impact": 3,
        "title": "Sensitive HTTP endpoint without authentication",
        "impact_description": "Configuration or device data is readable without logging in.",
        "recommendation": (
            "Require authentication on /config, /snapshot and management endpoints and avoid "
            "returning internal details."
        ),
    },
    "missing_security_headers": {
        "impact": 1,
        "title": "Missing HTTP security headers",
        "impact_description": "Responses lack hardening headers that reduce browser-side attacks.",
        "recommendation": (
            "Add X-Content-Type-Options: nosniff, a suitable Cache-Control and a "
            "Content-Security-Policy."
        ),
    },
}

DEFAULT_RULE = {
    "impact": 1,
    "title": "Unclassified finding",
    "impact_description": "No rule exists for this finding type yet.",
    "recommendation": "Review the finding manually.",
}


def _clamp(level: int) -> int:
    return max(1, min(3, level))


def score_finding(finding: dict) -> tuple[int, list[str]]:
    """Return (level 1-3, reasons) for one finding based on impact and evidence."""
    rule = RULES.get(finding.get("type"), DEFAULT_RULE)
    level = rule["impact"]
    reasons = [f"base impact {LEVELS[level - 1]}"]

    if finding.get("confirmed", True) is False:
        level -= 1
        reasons.append("lowered: evidence not confirmed")

    if finding.get("data_exposed"):
        level += 1
        reasons.append("raised: real device data was received")

    if finding.get("type") == "unauthenticated_sensitive_endpoint" and finding.get("endpoint") != "/config":
        level -= 1
        reasons.append("lowered: endpoint is not /config")

    return _clamp(level), reasons


def classify_finding(finding: dict) -> dict:
    """Return a copy of the finding with severity, recommendation and reasoning."""
    rule = RULES.get(finding.get("type"), DEFAULT_RULE)
    level, reasons = score_finding(finding)
    classified = dict(finding)
    classified.update({
        "title": rule["title"],
        "severity": LEVELS[level - 1],
        "impact": rule["impact_description"],
        "severity_reasoning": reasons,
        "recommendation": rule["recommendation"],
    })
    return classified


def analyze_findings(findings: list[dict]) -> list[dict]:
    """Classify all findings and sort them from High to Low."""
    classified = [classify_finding(f) for f in findings]
    classified.sort(key=lambda f: LEVELS.index(f["severity"]), reverse=True)
    return classified


def summarize(classified: list[dict]) -> dict:
    """Count findings per severity."""
    counts = {HIGH: 0, MEDIUM: 0, LOW: 0}
    for f in classified:
        counts[f["severity"]] += 1
    counts["total"] = len(classified)
    return counts
