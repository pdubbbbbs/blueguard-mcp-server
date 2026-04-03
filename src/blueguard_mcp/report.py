"""Report generation for BLE security assessments.

Produces human-readable text, JSON, or CSV output summarizing
the current BLE environment, threat assessment, and device inventory.
"""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from typing import Any

from blueguard_mcp.models import BLEDevice, ThreatAlert, ThreatLevel


def _header_block() -> str:
  """Return the BlueGuard ASCII header.

  Returns:
    Formatted header string.
  """
  return (
    "=" * 60 + "\n"
    "  BlueGuard Security — BLE Environment Report\n"
    "  Generated: " + datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC") + "\n"
    "=" * 60
  )


def generate_text_report(
  devices: list[BLEDevice],
  assessment: dict[str, Any],
  alerts: list[ThreatAlert],
) -> str:
  """Generate a human-readable text security report.

  Args:
    devices: All tracked devices.
    assessment: Environment assessment dict from ThreatEngine.
    alerts: Recent alerts.

  Returns:
    Multi-line text report.
  """
  lines: list[str] = [_header_block(), ""]

  # Environment summary
  lines.append("ENVIRONMENT SUMMARY")
  lines.append("-" * 40)
  lines.append(f"  Overall Threat Level : {assessment.get('threat_level', 'N/A')}")
  lines.append(f"  Overall Score        : {assessment.get('overall_score', 0)}")
  lines.append(f"  Total Devices        : {assessment.get('total_devices', 0)}")
  lines.append("")

  # Counts by category
  counts_cat = assessment.get("counts_by_category", {})
  if counts_cat:
    lines.append("  Devices by Category:")
    for cat, count in sorted(counts_cat.items()):
      lines.append(f"    {cat:<20s} {count}")
    lines.append("")

  # Counts by threat level
  counts_thr = assessment.get("counts_by_threat_level", {})
  if counts_thr:
    lines.append("  Devices by Threat Level:")
    for lvl, count in sorted(counts_thr.items()):
      lines.append(f"    {lvl:<20s} {count}")
    lines.append("")

  # Top threats
  top = assessment.get("top_threats", [])
  if top:
    lines.append("TOP THREATS")
    lines.append("-" * 40)
    for t in top:
      indicator = _threat_indicator(t.get("threat_level", "Safe"))
      lines.append(
        f"  {indicator} {t['name']:<25s} "
        f"Score: {t['threat_score']:<4d} "
        f"[{t['threat_level']}]"
      )
      lines.append(f"     Address: {t['address']}")
      lines.append(f"     Category: {t['category']}")
    lines.append("")

  # Device inventory
  lines.append("DEVICE INVENTORY")
  lines.append("-" * 40)
  if not devices:
    lines.append("  No devices discovered.")
  else:
    for device in sorted(devices, key=lambda d: -d.threat_score):
      indicator = _threat_indicator(device.threat_level.value)
      name = device.name or "(unnamed)"
      lines.append(
        f"  {indicator} {name:<30s} "
        f"RSSI: {device.rssi:>4d} dBm  "
        f"Score: {device.threat_score}"
      )
      lines.append(f"     Address: {device.address}")
      lines.append(f"     Category: {device.category.value}")
      if device.service_uuids:
        lines.append(f"     Services: {', '.join(device.service_uuids[:5])}")
      lines.append("")

  # Recent alerts
  if alerts:
    lines.append("RECENT ALERTS")
    lines.append("-" * 40)
    for alert in alerts[:10]:
      ts = alert.timestamp.strftime("%H:%M:%S")
      lines.append(
        f"  [{ts}] [{alert.severity.value}] "
        f"{alert.device_name or alert.device_address}: {alert.reason}"
      )
    lines.append("")

  lines.append("=" * 60)
  lines.append("  End of Report — BlueGuard Security LLC")
  lines.append("=" * 60)

  return "\n".join(lines)


def generate_json_report(
  devices: list[BLEDevice],
  assessment: dict[str, Any],
  alerts: list[ThreatAlert],
) -> str:
  """Generate a JSON security report.

  Args:
    devices: All tracked devices.
    assessment: Environment assessment dict.
    alerts: Recent alerts.

  Returns:
    Pretty-printed JSON string.
  """
  report = {
    "report_type": "BlueGuard BLE Security Report",
    "generated": datetime.now(timezone.utc).isoformat(),
    "assessment": assessment,
    "devices": [d.to_dict() for d in devices],
    "alerts": [a.to_dict() for a in alerts],
  }
  return json.dumps(report, indent=2, ensure_ascii=False, default=str)


def generate_csv_report(
  devices: list[BLEDevice],
  assessment: dict[str, Any],
  alerts: list[ThreatAlert],
) -> str:
  """Generate a CSV security report of the device inventory.

  Args:
    devices: All tracked devices.
    assessment: Environment assessment dict (included as header comment).
    alerts: Recent alerts (not included in CSV body).

  Returns:
    CSV-formatted string.
  """
  output = io.StringIO()
  writer = csv.writer(output)

  writer.writerow([
    "address", "name", "rssi", "threat_score", "threat_level",
    "category", "advertisement_count", "service_uuids",
    "first_seen", "last_seen",
  ])

  for device in sorted(devices, key=lambda d: -d.threat_score):
    writer.writerow([
      device.address,
      device.name or "",
      device.rssi,
      device.threat_score,
      device.threat_level.value,
      device.category.value,
      device.advertisement_count,
      ";".join(device.service_uuids),
      device.first_seen.isoformat(),
      device.last_seen.isoformat(),
    ])

  return output.getvalue()


def generate_report(
  format_type: str,
  devices: list[BLEDevice],
  assessment: dict[str, Any],
  alerts: list[ThreatAlert],
) -> str:
  """Route to the appropriate report generator.

  Args:
    format_type: One of 'text', 'json', 'csv'.
    devices: All tracked devices.
    assessment: Environment assessment dict.
    alerts: Recent alerts.

  Returns:
    Formatted report string.

  Raises:
    ValueError: If format_type is not recognized.
  """
  generators = {
    "text": generate_text_report,
    "json": generate_json_report,
    "csv": generate_csv_report,
  }
  generator = generators.get(format_type.lower())
  if generator is None:
    raise ValueError(
      f"Unknown report format '{format_type}'. "
      f"Supported: {', '.join(generators.keys())}"
    )
  return generator(devices, assessment, alerts)


def _threat_indicator(level: str) -> str:
  """Return a text-based threat indicator symbol.

  Args:
    level: Threat level string.

  Returns:
    Short indicator string.
  """
  indicators = {
    "Safe": "[OK]",
    "Low Risk": "[LO]",
    "Suspicious": "[!!]",
    "Danger": "[XX]",
  }
  return indicators.get(level, "[??]")
