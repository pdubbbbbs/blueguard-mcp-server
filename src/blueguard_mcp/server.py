"""BlueGuard Security MCP Server.

Exposes BLE scanning, threat analysis, baseline management, and reporting
as MCP tools for AI assistants like Claude.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from mcp.server.fastmcp import FastMCP

from blueguard_mcp.baseline import BaselineManager
from blueguard_mcp.ble_scanner import BLEScanner
from blueguard_mcp.models import DeviceCategory, ThreatLevel
from blueguard_mcp.report import generate_report
from blueguard_mcp.threat_engine import ThreatEngine

# Configure logging
logging.basicConfig(
  level=logging.INFO,
  format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
)
logger = logging.getLogger("blueguard.server")

# --- Shared state ---
scanner = BLEScanner()
threat_engine = ThreatEngine()
baseline_manager = BaselineManager()

# --- MCP Server ---
mcp = FastMCP(
  "blueguard",
  instructions=(
    "BlueGuard Security — BLE threat detection and environment monitoring. "
    "Scan for Bluetooth Low Energy devices, analyze threats, manage baselines, "
    "and generate security reports."
  ),
)


# =============================================================================
# PERCEPTION TOOLS
# =============================================================================


@mcp.tool()
async def ble_scan(
  duration_seconds: float = 10.0,
  min_rssi: int = -90,
) -> str:
  """Scan for nearby BLE (Bluetooth Low Energy) devices.

  Performs an active BLE scan and returns all discovered devices above the
  RSSI threshold. Each device is automatically scored for threat potential.
  Results are stored in memory for follow-up queries.

  Args:
    duration_seconds: How long to scan in seconds (default 10).
    min_rssi: Minimum signal strength in dBm (default -90). Devices weaker
      than this are ignored. Typical indoor range: -30 (very close) to
      -90 (far away).

  Returns:
    JSON string with scan results including device count, platform info,
    and a summary of each discovered device.
  """
  try:
    devices = await scanner.scan(
      duration=duration_seconds,
      min_rssi=min_rssi,
    )
  except RuntimeError as exc:
    return json.dumps({
      "error": str(exc),
      "hint": "Ensure Bluetooth is enabled and the system grants BLE access.",
    })

  # Score all discovered devices
  threat_engine.score_all(devices)

  result = {
    "status": "scan_complete",
    "platform": scanner.platform_info(),
    "duration_seconds": duration_seconds,
    "min_rssi": min_rssi,
    "device_count": len(devices),
    "devices": [d.to_summary() for d in devices],
  }
  return json.dumps(result, indent=2, default=str)


@mcp.tool()
async def ble_list_devices(
  category_filter: str | None = None,
  threat_level_filter: str | None = None,
  sort_by: str = "rssi",
) -> str:
  """List all BLE devices from the most recent scan(s).

  Returns devices currently tracked in memory. Use ble_scan first to
  populate the device list.

  Args:
    category_filter: Filter by device category. Options: Unknown, Phone,
      Audio, Wearable, Tracker, Beacon, Peripheral, Health, Attack Tool, IoT.
    threat_level_filter: Filter by threat level. Options: Safe, Low Risk,
      Suspicious, Danger.
    sort_by: Sort order — 'rssi' (strongest first), 'threat_score'
      (most dangerous first), or 'name' (alphabetical).

  Returns:
    JSON string with filtered device list.
  """
  cat_enum: DeviceCategory | None = None
  if category_filter:
    try:
      cat_enum = DeviceCategory(category_filter)
    except ValueError:
      return json.dumps({
        "error": f"Unknown category: '{category_filter}'",
        "valid_categories": [c.value for c in DeviceCategory],
      })

  devices = scanner.list_devices(
    category_filter=cat_enum,
    threat_level_filter=threat_level_filter,
    sort_by=sort_by,
  )

  return json.dumps({
    "total_tracked": len(scanner.devices),
    "filtered_count": len(devices),
    "filters": {
      "category": category_filter,
      "threat_level": threat_level_filter,
      "sort_by": sort_by,
    },
    "devices": [d.to_summary() for d in devices],
  }, indent=2, default=str)


@mcp.tool()
async def ble_device_detail(address: str) -> str:
  """Get detailed information about a specific BLE device.

  Returns full device data including manufacturer info, service UUIDs,
  GATT services (if interrogated), threat analysis, and signal history.

  Args:
    address: Device address (MAC address on Linux/Windows, UUID on macOS).

  Returns:
    JSON string with full device details, or error if not found.
  """
  device = scanner.get_device(address)
  if device is None:
    return json.dumps({
      "error": f"Device not found: {address}",
      "hint": "Run ble_scan first, then use an address from the results.",
    })

  return json.dumps(device.to_dict(), indent=2, default=str)


@mcp.tool()
async def ble_interrogate(
  address: str,
  timeout: float = 10.0,
) -> str:
  """Connect to a BLE device and discover its GATT services.

  Establishes a BLE connection and enumerates all GATT services and
  characteristics. This provides deeper insight into what the device
  offers and can reveal suspicious services. The device must be in range.

  WARNING: Connecting to unknown devices may alert their owner or trigger
  security mechanisms.

  Args:
    address: Device address to connect to.
    timeout: Connection timeout in seconds (default 10).

  Returns:
    JSON string with the GATT service tree, or error details.
  """
  try:
    services = await scanner.interrogate(address, timeout=timeout)
  except RuntimeError as exc:
    return json.dumps({
      "error": str(exc),
      "hint": "The device may be out of range, not connectable, or paired to another host.",
    })

  # Re-score after interrogation (may find writable chars)
  device = scanner.get_device(address)
  if device:
    threat_engine.score_device(device)

  result = {
    "address": address,
    "service_count": len(services),
    "services": [
      {
        "uuid": svc.uuid,
        "description": svc.description,
        "characteristic_count": len(svc.characteristics),
        "characteristics": [
          {
            "uuid": c.uuid,
            "handle": c.handle,
            "properties": c.properties,
            "description": c.description,
          }
          for c in svc.characteristics
        ],
      }
      for svc in services
    ],
  }

  if device:
    result["updated_threat_score"] = device.threat_score
    result["updated_threat_level"] = device.threat_level.value

  return json.dumps(result, indent=2, default=str)


# =============================================================================
# ANALYSIS TOOLS
# =============================================================================


@mcp.tool()
async def ble_threat_assessment() -> str:
  """Get the current BLE environment threat assessment.

  Analyzes all tracked devices and produces an overall threat level,
  device counts by category and threat level, and a list of the top
  threats. Run ble_scan first to populate device data.

  Returns:
    JSON string with overall_score, threat_level, device counts,
    and top_threats list.
  """
  devices = list(scanner.devices.values())
  assessment = threat_engine.assess_environment(devices)
  return json.dumps(assessment, indent=2, default=str)


@mcp.tool()
async def ble_get_alerts(
  min_severity: str | None = None,
  limit: int = 20,
) -> str:
  """Get recent threat alerts from the BLE security engine.

  Alerts are generated automatically when devices score above the
  Safe threshold during scanning and analysis.

  Args:
    min_severity: Minimum severity to include. Options: Safe, Low Risk,
      Suspicious, Danger. Default: include all.
    limit: Maximum number of alerts to return (default 20).

  Returns:
    JSON string with alert list.
  """
  sev_enum: ThreatLevel | None = None
  if min_severity:
    try:
      sev_enum = ThreatLevel(min_severity)
    except ValueError:
      return json.dumps({
        "error": f"Unknown severity: '{min_severity}'",
        "valid_levels": [l.value for l in ThreatLevel],
      })

  alerts = threat_engine.get_alerts(min_severity=sev_enum, limit=limit)
  return json.dumps({
    "total_alerts": len(threat_engine.alerts),
    "returned": len(alerts),
    "filters": {"min_severity": min_severity, "limit": limit},
    "alerts": [a.to_dict() for a in alerts],
  }, indent=2, default=str)


# =============================================================================
# BASELINE TOOLS
# =============================================================================


@mcp.tool()
async def ble_create_baseline(name: str) -> str:
  """Save the current BLE environment as a named baseline.

  Captures all currently tracked devices (from the most recent scan)
  as a snapshot. Use ble_compare_baseline later to detect changes.

  Args:
    name: A descriptive name for this baseline (e.g., 'office-normal',
      'home-evening', 'conference-room-3').

  Returns:
    JSON string confirming creation with device count.
  """
  devices = list(scanner.devices.values())
  if not devices:
    return json.dumps({
      "error": "No devices in memory. Run ble_scan first.",
    })

  baseline = baseline_manager.create(name, devices)
  return json.dumps({
    "status": "baseline_created",
    "name": baseline.name,
    "created": baseline.created.isoformat(),
    "device_count": len(baseline.devices),
  }, indent=2, default=str)


@mcp.tool()
async def ble_compare_baseline(name: str) -> str:
  """Compare the current BLE environment against a saved baseline.

  Identifies new devices that weren't in the baseline, devices that
  have disappeared, and devices whose properties have changed (name,
  RSSI delta > 20 dBm, new services).

  Args:
    name: Name of the baseline to compare against.

  Returns:
    JSON string with new, missing, and changed devices, or error.
  """
  devices = list(scanner.devices.values())
  if not devices:
    return json.dumps({
      "error": "No devices in memory. Run ble_scan first.",
    })

  result = baseline_manager.compare(name, devices)
  if result is None:
    return json.dumps({
      "error": f"Baseline '{name}' not found.",
      "hint": "Use ble_list_baselines to see available baselines.",
    })

  return json.dumps(result, indent=2, default=str)


@mcp.tool()
async def ble_list_baselines() -> str:
  """List all saved BLE environment baselines.

  Returns:
    JSON string with baseline names, creation times, and device counts.
  """
  baselines = baseline_manager.list_all()
  return json.dumps({
    "baseline_count": len(baselines),
    "baselines_dir": str(baseline_manager.baselines_dir),
    "baselines": baselines,
  }, indent=2, default=str)


@mcp.tool()
async def ble_add_trusted(
  baseline_name: str,
  device_address: str,
) -> str:
  """Mark a device as trusted in a baseline.

  Trusted devices are flagged during baseline comparisons so new
  appearances of known-good devices don't trigger false alarms.

  Args:
    baseline_name: Name of the baseline to modify.
    device_address: Address of the device to mark as trusted.

  Returns:
    JSON string confirming the update.
  """
  success = baseline_manager.add_trusted(baseline_name, device_address)
  if not success:
    return json.dumps({
      "error": f"Baseline '{baseline_name}' not found.",
    })

  return json.dumps({
    "status": "device_trusted",
    "baseline": baseline_name,
    "device_address": device_address,
  }, indent=2, default=str)


# =============================================================================
# ACTION TOOLS
# =============================================================================


@mcp.tool()
async def ble_start_monitoring(
  interval_seconds: float = 15.0,
  min_rssi: int = -90,
) -> str:
  """Start continuous background BLE scanning.

  The scanner will repeatedly scan at the given interval and
  automatically score new devices. Alerts are generated in real time.
  Use ble_get_alerts to retrieve them.

  Args:
    interval_seconds: Seconds between scan cycles (default 15).
    min_rssi: Minimum RSSI threshold (default -90).

  Returns:
    JSON string confirming monitoring started.
  """
  if scanner.is_monitoring:
    return json.dumps({
      "status": "already_monitoring",
      "hint": "Use ble_stop_monitoring to stop, then restart.",
    })

  await scanner.start_monitoring(
    interval=interval_seconds,
    min_rssi=min_rssi,
  )

  return json.dumps({
    "status": "monitoring_started",
    "interval_seconds": interval_seconds,
    "min_rssi": min_rssi,
    "hint": "Use ble_get_alerts and ble_threat_assessment to check status.",
  }, indent=2, default=str)


@mcp.tool()
async def ble_stop_monitoring() -> str:
  """Stop continuous background BLE scanning.

  Returns:
    JSON string confirming monitoring stopped.
  """
  if not scanner.is_monitoring:
    return json.dumps({
      "status": "not_monitoring",
    })

  await scanner.stop_monitoring()
  return json.dumps({
    "status": "monitoring_stopped",
    "total_devices_tracked": len(scanner.devices),
  }, indent=2, default=str)


# =============================================================================
# REPORTING TOOLS
# =============================================================================


@mcp.tool()
async def ble_export_report(format: str = "text") -> str:
  """Generate a BLE security report.

  Produces a comprehensive report covering the environment assessment,
  device inventory, and recent alerts.

  Args:
    format: Output format — 'text' (human-readable), 'json' (structured),
      or 'csv' (spreadsheet-compatible). Default: text.

  Returns:
    The formatted report as a string.
  """
  devices = list(scanner.devices.values())
  assessment = threat_engine.assess_environment(devices)
  alerts = threat_engine.get_alerts(limit=20)

  try:
    report = generate_report(format, devices, assessment, alerts)
  except ValueError as exc:
    return json.dumps({"error": str(exc)})

  return report


# =============================================================================
# Entry point
# =============================================================================


def main() -> None:
  """Run the BlueGuard MCP server."""
  logger.info("Starting BlueGuard Security MCP Server")
  mcp.run()


if __name__ == "__main__":
  main()
