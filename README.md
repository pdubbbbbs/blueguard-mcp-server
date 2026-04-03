# BlueGuard MCP Server

**BLE (Bluetooth Low Energy) threat detection for AI assistants.**

BlueGuard Security MCP Server lets Claude and other AI assistants scan for
nearby BLE devices, analyze threats, manage environment baselines, and generate
security reports — all through the Model Context Protocol.

## Features

- **BLE Scanning** — Discover nearby Bluetooth Low Energy devices with signal strength filtering
- **Threat Analysis** — Automatic scoring based on suspicious names, attack-tool signatures, proximity, RSSI anomalies, and GATT service inspection
- **GATT Interrogation** — Connect to devices and enumerate services/characteristics
- **Environment Baselines** — Snapshot your environment and detect new, missing, or changed devices
- **Continuous Monitoring** — Background scanning with real-time alert generation
- **Report Generation** — Export security reports in text, JSON, or CSV format

## Requirements

- Python 3.11+
- Bluetooth Low Energy hardware (built-in on most modern laptops)
- macOS, Linux, or Windows (uses [bleak](https://github.com/hbldh/bleak) for cross-platform BLE)

### Platform Notes

| Platform | BLE Backend      | Device Addresses         |
|----------|------------------|--------------------------|
| macOS    | CoreBluetooth    | UUIDs (not MAC addresses)|
| Linux    | BlueZ (D-Bus)    | MAC addresses            |
| Windows  | WinRT            | MAC addresses            |

On **macOS**, Bluetooth must be enabled in System Settings and the terminal
application needs Bluetooth access permission.

On **Linux**, you may need to run with `sudo` or add your user to the
`bluetooth` group.

## Installation

### From PyPI (when published)

```bash
pip install blueguard-mcp-server
```

### From source

```bash
git clone https://github.com/pdubbbbbs/blueguard-mcp-server.git
cd blueguard-mcp-server
pip install -e .
```

### Using uvx (no install needed)

```bash
uvx blueguard-mcp-server
```

## Usage with Claude Code

Add the server to your Claude Code MCP configuration.

### Option 1: Global config (~/.claude/settings.json)

```json
{
  "mcpServers": {
    "blueguard": {
      "command": "uvx",
      "args": ["blueguard-mcp-server"]
    }
  }
}
```

### Option 2: Project config (.mcp.json in your project root)

```json
{
  "mcpServers": {
    "blueguard": {
      "command": "uvx",
      "args": ["blueguard-mcp-server"]
    }
  }
}
```

### Option 3: If installed locally with pip

```json
{
  "mcpServers": {
    "blueguard": {
      "command": "blueguard-mcp-server"
    }
  }
}
```

### Option 4: Run from source

```json
{
  "mcpServers": {
    "blueguard": {
      "command": "python",
      "args": ["-m", "blueguard_mcp.server"],
      "cwd": "/path/to/blueguard-mcp-server/src"
    }
  }
}
```

## MCP Tools

### Perception

| Tool | Description |
|------|-------------|
| `ble_scan` | Scan for BLE devices (duration, min RSSI) |
| `ble_list_devices` | List tracked devices with filtering and sorting |
| `ble_device_detail` | Get full details on a specific device |
| `ble_interrogate` | Connect and discover GATT services/characteristics |

### Analysis

| Tool | Description |
|------|-------------|
| `ble_threat_assessment` | Overall environment threat level and top threats |
| `ble_get_alerts` | Recent threat alerts with severity filtering |

### Baselines

| Tool | Description |
|------|-------------|
| `ble_create_baseline` | Save current environment as a named snapshot |
| `ble_compare_baseline` | Detect new/missing/changed devices vs. a baseline |
| `ble_list_baselines` | List all saved baselines |
| `ble_add_trusted` | Mark a device as trusted in a baseline |

### Action

| Tool | Description |
|------|-------------|
| `ble_start_monitoring` | Start continuous background scanning |
| `ble_stop_monitoring` | Stop background scanning |

### Reporting

| Tool | Description |
|------|-------------|
| `ble_export_report` | Generate a security report (text/json/csv) |

## Threat Scoring

Devices are scored based on multiple heuristics:

| Signal | Score | Description |
|--------|-------|-------------|
| Suspicious name | +60 | Names containing flipper, bettercap, ubertooth, etc. |
| Very close unknown | +30 | Unknown device with RSSI > -40 dBm |
| RSSI flood | +20 | High variance in signal strength (advertisement flooding) |
| Attack tool UUID | +70 | Known attack-tool GATT service UUIDs |
| Open DFU/debug | +40 | Device firmware update or debug services exposed |
| Writable w/o auth | +30 | Writable GATT characteristics without authentication |

**Threat levels:**

- **Safe** (0-19) — Normal, expected devices
- **Low Risk** (20-49) — Minor anomalies worth noting
- **Suspicious** (50-79) — Warrants investigation
- **Danger** (80+) — Likely attack tool or active threat

## Baselines

Baselines are stored as JSON files in `~/.blueguard/baselines/`. Each captures
the set of visible devices at a point in time. When you compare against a
baseline, BlueGuard reports:

- **New devices** — Appeared since the baseline was created
- **Missing devices** — Were in the baseline but are no longer visible
- **Changed devices** — Name changed, RSSI shifted >20 dBm, or new services appeared

Trusted devices can be marked to reduce noise in comparisons.

## Example Session

```
You: Scan for BLE devices around me

Claude: [calls ble_scan with duration_seconds=10]
I found 12 BLE devices. Here's a summary:
- 4 phones (Apple devices)
- 3 audio devices (AirPods, speakers)
- 1 tracker (AirTag)
- 4 unknown devices
Overall threat level: Safe (score 0)

You: Any of those look suspicious?

Claude: [calls ble_threat_assessment]
All devices scored Safe. No known attack tools detected.
The 4 unknown devices have weak signals (-75 to -88 dBm) which
suggests they're in neighboring rooms.

You: Save this as my office baseline

Claude: [calls ble_create_baseline with name="office-normal"]
Baseline "office-normal" saved with 12 devices.

You: [next day] Scan again and compare to my office baseline

Claude: [calls ble_scan, then ble_compare_baseline with name="office-normal"]
Compared against baseline "office-normal" (created yesterday):
- 2 new devices appeared
- 1 device from yesterday is missing
- 10 devices matched
The new devices are both phones — likely coworkers who arrived.
```

## Development

```bash
# Install dev dependencies
pip install -e ".[dev]"

# Run tests
pytest

# Run the server directly
python -m blueguard_mcp.server
```

## License

MIT License. Copyright (c) 2024-2026 BlueGuard Security LLC.
