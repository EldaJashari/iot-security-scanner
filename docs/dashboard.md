# Streamlit Dashboard

The dashboard reads JSON reports from `reports/` and does not reimplement scanner checks. It combines matching `scan_id` copies from `reports/generated/` and `reports/history/`, preferring the history copy because it includes change-detection results.

## Install

Install Nmap separately and make sure `nmap` is available on `PATH`. From the project root, create and activate a virtual environment, then install the Python requirements.

Windows PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Kali Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Start the local lab and dashboard

Start the broker:

```bash
docker compose up -d
```

To show the complete inventory, start the simulated camera, gateway, and sensor in separate terminals using the same activated environment:

```bash
python lab/camera/iot_camera.py
python lab/gateway/iot_gateway.py
python lab/sensor/smart_sensor.py
```

On Kali, use `python3` if `python` is not configured. Start the dashboard from the project root:

```bash
streamlit run dashboard/app.py
```

The **Run new scan** button calls the same reusable scan workflow used by `python main.py`. It shows scan progress, saves the JSON report and change history, then refreshes the dashboard. Reports are loaded dynamically from `reports/`; no sample scan data is bundled into the interface. The scanner and simulated services use the local lab targets.

Timestamps are stored in UTC and displayed in `Europe/Belgrade` local time, including automatic CET/CEST changes. The `tzdata` Python dependency supplies timezone data on Windows and other systems without an IANA timezone database. If local timezone data cannot be loaded, timestamps remain viewable in UTC and the display identifies the fallback.

If the dashboard reports no JSON reports, run a scan with the local lab services available or select **Run new scan**. Malformed report files are skipped and counted on screen.
