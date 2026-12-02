# Tiny SSH Honeypot

A lightweight SSH honeypot written in Python using Paramiko. The project captures incoming SSH connections and login attempts, stores events in JSONL format, and analyzes collected data to identify suspicious activity.

The project also includes a simple brute-force detection rule mapped to the MITRE ATT&CK framework.

## Features

### SSH Honeypot
- SSH server implemented using Paramiko.
- Listens on port `2222` on all network interfaces (`0.0.0.0`).
- Simulates an OpenSSH server using a custom SSH banner.
- Accepts incoming SSH connections.
- Captures attempted usernames and passwords from incoming SSH authentication requests.
- Rejects all authentication attempts.
- Generates an RSA host key automatically if one does not exist.

### Event Logging

All events are stored in `honeypot.jsonl` in JSON Lines format.

The honeypot records three main event types:

| Event | Description |
|---|---|
| `connection` | Incoming SSH connection |
| `login_attempt` | Failed authentication attempt |
| `disconnect` | Client disconnected |
| `error` | Error during connection handling |

Each event contains a UTC timestamp.

Example login event:

```json
{
  "event": "login_attempt",
  "src_ip": "192.0.2.10",
  "username": "admin",
  "password": "password123",
  "ts": "2026-12-02T12:00:00+00:00"
}
```

### Log Analysis

The `analyze.py` script processes collected events and provides:

- Total number of incoming connections.
- Total number of login attempts.
- Top 5 source IP addresses.
- Top 5 attempted usernames.
- Top 5 attempted passwords.

### Brute Force Detection

The analyzer implements a simple detection rule based on a sliding time window.

**Detection condition:**

An alert is generated when a single source IP address performs more than 10 login attempts within 60 seconds.

| Parameter | Value |
|---|---|
| Detection threshold | More than 10 attempts |
| Time window | 60 seconds |
| Aggregation field | `src_ip` |
| Detection type | Brute Force |
| MITRE ATT&CK | T1110 |

Example alert:

```json
{
  "src_ip": "192.0.2.10",
  "attempts": 11,
  "window_seconds": 60,
  "first_seen": "2026-12-02T12:00:00+00:00",
  "last_seen": "2026-12-02T12:00:45+00:00",
  "mitre_attack": "T1110 - Brute Force"
}
```

Detected alerts are printed to the terminal and saved to `alerts.json`.

## MITRE ATT&CK Mapping

| Technique ID | Technique | Project implementation | Status |
|---|---|---|---|
| T1110 | Brute Force | Detection of repeated SSH login attempts from a single IP address | Implemented|
| T1046 | Network Service Discovery | Relevant to reconnaissance and scanning activity targeting network services | Planned |

### T1110 – Brute Force

The honeypot captures repeated SSH authentication attempts. The analyzer identifies source IP addresses exceeding the configured login attempt threshold within a 60-second window.

### T1046 – Network Service Discovery (Not Implemented)

The honeypot listens for incoming SSH connections on port 2222. Connection events can provide useful data for investigating network reconnaissance.

Full network service discovery detection is not currently implemented. Detecting port scans would require additional analysis of destination ports and connection patterns.

## Project Structure

```text
tiny-honeypot/
│
├── honeypot.py          # SSH honeypot server
├── analyze.py           # Log analysis and detection
├── honeypot.jsonl       # Sample event logs
├── alerts.json          # Generated detection alerts
├── users.txt            # Sample usernames
├── pass.txt             # Sample passwords
├── host_rsa.key         # Generated SSH private key (not committed)
├── requirements.txt     # Python dependencies
├── .gitignore
└── README.md
```

## Requirements

- Python 3.9+
- Paramiko

Install dependencies:

```bash
pip install paramiko
```

Alternatively, create a virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate
pip install paramiko
```

On Windows:

```powershell
venv\Scripts\activate
pip install paramiko
```

## Usage

### 1. Start the honeypot

```bash
python honeypot.py
```

Expected output:

```text
[*] Honeypot listens on port 2222
```

The server listens for incoming SSH connections on port 2222.

### 2. Generate sample activity

From another terminal, connect to the honeypot:

```bash
ssh -p 2222 admin@127.0.0.1
```

Authentication attempts will be logged and rejected.

### 3. Analyze collected logs

Run:

```bash
python analyze.py
```

The analyzer reads `honeypot.jsonl`, displays statistics, detects potential brute-force activity, and generates `alerts.json`.

## Configuration

Detection parameters can be modified directly in `analyze.py`:

```python
THRESHOLD = 10
WINDOW_SECONDS = 60
```

For example, setting `THRESHOLD = 5` will generate an alert after more than 5 login attempts from the same IP within 60 seconds.

## Security Notes

- The honeypot rejects all SSH authentication attempts.
- The SSH host private key is generated locally and should not be committed to version control.
- Sample usernames, passwords, and logs are provided for testing purposes.
- Captured credentials may contain sensitive information and should be handled carefully.
- The honeypot should preferably run in an isolated environment, such as a dedicated VM or container.
- Do not expose the honeypot to the public internet without appropriate network isolation and firewall rules.

## Limitations

- Brute-force detection is based on a single source IP address.
- Distributed brute-force attempts are not detected by the current rule.
- Detection is performed offline using previously collected logs.
- Port scanning detection (T1046) is not yet implemented.
- The honeypot currently emulates only a basic SSH authentication service.

## Future Improvements

- Implement network port scanning detection (T1046).
- Add real-time alerting.
- Introduce configurable detection thresholds.
- Add IP address reputation checks.
- Improve alert severity classification.
- Add visualizations and dashboards for collected events.

## Disclaimer

This project was developed for educational and cybersecurity research purposes.

Run the honeypot only in environments where you have authorization to monitor network traffic.
