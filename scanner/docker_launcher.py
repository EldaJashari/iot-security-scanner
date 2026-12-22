"""Host-side Docker inspection and on-demand scanner-container launcher."""

from dataclasses import dataclass
import ipaddress
import json
from pathlib import Path
from pathlib import PurePosixPath
import subprocess
import uuid
from typing import Iterable

from scanner import cve_mapper


LAB_NETWORK_NAME = "iot-security-lab"
PROJECT_ROOT = Path(__file__).resolve().parents[1]
REPORTS_DIR = PROJECT_ROOT / "reports"
CONTAINER_REPORTS_DIR = PurePosixPath("/app/reports")


class DockerNetworkValidationError(RuntimeError):
    """Raised when Docker metadata does not describe the expected lab."""


@dataclass(frozen=True)
class LabNetwork:
    """Validated network metadata and live endpoint addresses."""

    name: str
    network_id: str
    subnet: str
    addresses: tuple[str, ...]
    device_endpoints: tuple[dict, ...] = ()


def _single_inspect_object(inspect_data) -> dict:
    if isinstance(inspect_data, list) and len(inspect_data) == 1:
        inspect_data = inspect_data[0]
    if not isinstance(inspect_data, dict):
        raise DockerNetworkValidationError("Docker returned invalid network metadata.")
    return inspect_data


def _ipv4_network(configs: Iterable[dict]) -> ipaddress.IPv4Network:
    networks = []
    for config in configs:
        if not isinstance(config, dict) or not config.get("Subnet"):
            continue
        try:
            network = ipaddress.ip_network(config["Subnet"], strict=True)
        except ValueError as exc:
            raise DockerNetworkValidationError("Docker returned an invalid network subnet.") from exc
        if isinstance(network, ipaddress.IPv4Network):
            networks.append(network)

    if len(networks) != 1:
        raise DockerNetworkValidationError(
            "The IoT lab must have exactly one IPv4 subnet in Docker network metadata."
        )
    return networks[0]


def _endpoint_addresses(containers, subnet: ipaddress.IPv4Network) -> tuple[str, ...]:
    if not isinstance(containers, dict) or not containers:
        raise DockerNetworkValidationError(
            "No connected containers were found on the IoT lab network. Start the lab first."
        )

    parsed = set()
    for container_name, endpoint in containers.items():
        if not isinstance(endpoint, dict):
            raise DockerNetworkValidationError("Docker returned invalid container endpoint metadata.")
        value = endpoint.get("IPv4Address")
        if not isinstance(value, str) or not value:
            raise DockerNetworkValidationError(
                f"Connected container {container_name!r} has no IPv4 address."
            )
        try:
            address = ipaddress.ip_interface(value).ip
        except ValueError as exc:
            raise DockerNetworkValidationError(
                f"Connected container {container_name!r} has an invalid IPv4 address."
            ) from exc
        if not isinstance(address, ipaddress.IPv4Address):
            raise DockerNetworkValidationError(
                f"Connected container {container_name!r} has a non-IPv4 address."
            )
        if address not in subnet:
            raise DockerNetworkValidationError(
                f"Connected container {container_name!r} is outside the inspected lab subnet."
            )
        if address in (subnet.network_address, subnet.broadcast_address):
            raise DockerNetworkValidationError(
                f"Connected container {container_name!r} has a non-usable subnet address."
            )
        if address in parsed:
            raise DockerNetworkValidationError("Docker returned duplicate connected container addresses.")
        parsed.add(address)

    return tuple(str(address) for address in sorted(parsed, key=int))


def validate_network_metadata(inspect_data, expected_name: str = LAB_NETWORK_NAME) -> LabNetwork:
    """Validate one Docker network inspect result and extract its live IPs."""
    metadata = _single_inspect_object(inspect_data)
    if metadata.get("Name") != expected_name:
        raise DockerNetworkValidationError(
            f"Expected Docker network {expected_name!r}; received {metadata.get('Name')!r}."
        )
    if metadata.get("Driver") != "bridge":
        raise DockerNetworkValidationError("The IoT lab network must use Docker's bridge driver.")
    if metadata.get("Internal") is not True:
        raise DockerNetworkValidationError("The IoT lab network must have Internal set to true.")

    ipam = metadata.get("IPAM")
    configs = ipam.get("Config") if isinstance(ipam, dict) else None
    if not isinstance(configs, list):
        raise DockerNetworkValidationError("Docker returned no usable IPAM configuration.")
    subnet = _ipv4_network(configs)
    addresses = _endpoint_addresses(metadata.get("Containers"), subnet)

    network_id = metadata.get("Id")
    if not isinstance(network_id, str) or not network_id:
        raise DockerNetworkValidationError("Docker returned no network ID.")
    return LabNetwork(
        name=expected_name,
        network_id=network_id,
        subnet=str(subnet),
        addresses=addresses,
    )


def inspect_lab_network(
    docker_command: str = "docker",
    expected_name: str = LAB_NETWORK_NAME,
    timeout: float = 15.0,
) -> LabNetwork:
    """Authoritatively inspect and validate the lab network through Docker CLI."""
    command = [docker_command, "network", "inspect", expected_name]
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("Docker CLI is unavailable or not in PATH.") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("Docker network inspection timed out.") from exc

    if result.returncode != 0:
        detail = result.stderr.strip() or "Docker network inspection failed."
        raise RuntimeError(detail)
    try:
        inspect_data = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise DockerNetworkValidationError("Docker returned malformed network JSON.") from exc
    network = validate_network_metadata(inspect_data, expected_name=expected_name)
    metadata = _single_inspect_object(inspect_data)
    containers = metadata.get("Containers", {})
    endpoint_by_id = {
        container_id: item.get("IPv4Address", "").split("/")[0]
        for container_id, item in containers.items()
        if isinstance(container_id, str)
        and isinstance(item, dict)
        and item.get("IPv4Address")
    }
    if not endpoint_by_id:
        return network
    device_endpoints = []
    for endpoint_id, address in endpoint_by_id.items():
        try:
            result = subprocess.run(
                [docker_command, "inspect", endpoint_id], capture_output=True,
                text=True, timeout=timeout, check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue
        if result.returncode != 0:
            # A container can disappear between network inspection and label
            # inspection. Keep processing other endpoints independently.
            continue
        try:
            inspected = json.loads(result.stdout)
        except json.JSONDecodeError:
            continue
        if not isinstance(inspected, list) or len(inspected) != 1:
            continue
        container = inspected[0]
        if not isinstance(container, dict):
            continue
        device_id = (container.get("Config", {}).get("Labels") or {}).get("iot.device_id")
        container_id = container.get("Id")
        if (isinstance(container_id, str)
                and (endpoint_id == container_id or endpoint_id.startswith(container_id)
                     or container_id.startswith(endpoint_id))
                and isinstance(device_id, str) and device_id.strip() and address):
            device_endpoints.append({"device_id": device_id, "ip_address": address})
    return LabNetwork(network.name, network.network_id, network.subnet, network.addresses,
                      tuple(device_endpoints))


def _run_compose(command: list[str], timeout: float) -> subprocess.CompletedProcess:
    try:
        result = subprocess.run(
            command,
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("Docker Compose is unavailable. Install Docker Compose v2 and check PATH.") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("The scanner container command timed out.") from exc
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or "Docker Compose scanner command failed."
        raise RuntimeError(detail)
    return result


def resolve_host_report_path(container_path: str, reports_dir: Path | None = None) -> Path:
    """Translate a report path under the mounted /app/reports to its host path."""
    try:
        if not isinstance(container_path, str) or not container_path:
            raise ValueError("empty report path")
        container_report = PurePosixPath(container_path)
        relative = container_report.relative_to(CONTAINER_REPORTS_DIR)
    except (ValueError, TypeError) as exc:
        raise RuntimeError("Scanner returned a report path outside the mounted reports directory.") from exc
    if not relative.parts or any(part in (".", "..") for part in relative.parts):
        raise RuntimeError("Scanner returned an unsafe report path.")
    try:
        host_reports_dir = (Path(reports_dir) if reports_dir is not None else REPORTS_DIR).resolve()
        candidate = host_reports_dir.joinpath(*relative.parts).resolve()
        candidate.relative_to(host_reports_dir)
    except (OSError, RuntimeError) as exc:
        raise RuntimeError("Could not safely resolve the host report path.") from exc
    except ValueError as exc:
        raise RuntimeError("Scanner report path escapes the host reports directory.") from exc
    return candidate


def _load_host_report(container_path: str, scan_id: str) -> tuple[Path, dict]:
    host_path = resolve_host_report_path(container_path)
    try:
        with host_path.open(encoding="utf-8") as handle:
            saved_report = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Scanner report is missing, inaccessible, or malformed on the host: {host_path}") from exc
    if not isinstance(saved_report, dict) or saved_report.get("scan_id") != scan_id:
        raise RuntimeError("Host report does not match the current scan ID.")
    if not isinstance(saved_report.get("findings"), list) or not isinstance(saved_report.get("inventory"), dict):
        raise RuntimeError("Host report is incomplete.")
    return host_path, saved_report


def run_container_validation(
    docker_command: str = "docker",
    timeout: float = 600.0,
) -> dict:
    """Build and run the temporary connectivity and report-mount validation.

    The Docker daemon's network inspection is authoritative. The container
    receives that snapshot and separately checks its own interface and route.
    """
    network = inspect_lab_network(docker_command=docker_command)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    marker_name = f".scanner-stage2-{uuid.uuid4().hex}.json"
    marker_path = REPORTS_DIR / marker_name
    if marker_path.exists():
        raise RuntimeError("Refusing to overwrite an existing scanner validation marker.")

    common = [docker_command, "compose", "-f", str(PROJECT_ROOT / "docker-compose.yml")]
    _run_compose(common + ["build", "scanner"], timeout=timeout)
    command = common + [
        "run", "--rm", "--no-deps",
        "-e", f"IOT_LAB_NETWORK_NAME={network.name}",
        "-e", f"IOT_LAB_NETWORK_ID={network.network_id}",
        "-e", "IOT_LAB_INTERNAL=true",
        "-e", f"IOT_LAB_SUBNET={network.subnet}",
        "-e", f"IOT_LAB_ADDRESSES={json.dumps(network.addresses)}",
        "-e", f"IOT_LAB_DEVICE_ENDPOINTS={json.dumps(network.device_endpoints)}",
        "-e", f"IOT_SCANNER_MARKER={marker_name}",
        "scanner",
    ]
    result = _run_compose(command, timeout=timeout)

    try:
        with marker_path.open(encoding="utf-8") as handle:
            persistence = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError("Scanner container did not persist its validation result to reports/.") from exc
    finally:
        marker_path.unlink(missing_ok=True)

    try:
        container_result = json.loads(result.stdout.strip().splitlines()[-1])
    except (IndexError, json.JSONDecodeError) as exc:
        raise RuntimeError("Scanner container returned malformed validation output.") from exc
    if persistence != container_result:
        raise RuntimeError("Scanner container output did not match its persisted report-directory result.")
    return container_result


def run_container_scan(docker_command: str = "docker", timeout: float = 600.0,
                       progress_callback=None) -> dict:
    """Run the integrated scanner with a fresh, validated Docker endpoint snapshot."""
    if progress_callback is not None:
        progress_callback("Inspecting and validating the IoT lab network")
    network = inspect_lab_network(docker_command=docker_command)
    common = [docker_command, "compose", "-f", str(PROJECT_ROOT / "docker-compose.yml")]
    _run_compose(common + ["build", "scanner"], timeout=timeout)
    if progress_callback is not None:
        progress_callback("Scanning validated IoT lab endpoints")
    command = common + [
        "run", "--rm", "--no-deps",
        "-e", f"IOT_LAB_NETWORK_NAME={network.name}",
        "-e", f"IOT_LAB_NETWORK_ID={network.network_id}",
        "-e", "IOT_LAB_INTERNAL=true",
        "-e", f"IOT_LAB_SUBNET={network.subnet}",
        "-e", f"IOT_LAB_ADDRESSES={json.dumps(network.addresses)}",
        "-e", f"IOT_LAB_DEVICE_ENDPOINTS={json.dumps(network.device_endpoints)}",
        "scanner", "python", "main.py",
    ]
    result = _run_compose(command, timeout=timeout)
    try:
        report = json.loads(result.stdout.strip().splitlines()[-1])
    except (IndexError, json.JSONDecodeError) as exc:
        raise RuntimeError("Scanner container did not return its saved JSON report metadata.") from exc
    if not isinstance(report, dict) or not report.get("scan_id") or not report.get("report_path"):
        raise RuntimeError("Scanner container returned an incomplete scan report.")
    host_path, saved_report = _load_host_report(report["report_path"], report["scan_id"])
    # The lab network is internal, so the container could not reach NVD.
    # Complete the CVE mapping here on the host (report and history copy).
    if progress_callback is not None:
        progress_callback("Mapping detected software versions to CVEs (NVD)")
    try:
        saved_report = cve_mapper.enrich_saved_report(host_path)
    except (OSError, ValueError) as exc:
        saved_report.setdefault("cve_mapping", {"source": cve_mapper.SOURCE_NAME, "status": "error",
                                                "error": str(exc), "software": [], "summary": {}})
    report["container_report_path"] = report["report_path"]
    report["report_path"] = str(host_path)
    # Return the persisted artifact, keeping the exact metadata returned by the
    # process only where it describes the path translation.
    saved_report["report_path"] = str(host_path)
    saved_report["container_report_path"] = report["container_report_path"]
    report = saved_report
    if progress_callback is not None:
        progress_callback("Docker IoT Lab scan and report generation complete")
    return report


if __name__ == "__main__":
    try:
        print(json.dumps(run_container_scan(), indent=2))
    except RuntimeError as exc:
        raise SystemExit(f"On-demand scanner validation failed: {exc}") from exc
