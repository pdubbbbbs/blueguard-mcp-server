"""Threat analysis engine for BLE devices.

Scores devices based on name patterns, signal behavior, known attack tool
service UUIDs, and GATT service characteristics. Ported from the original
BlueGuard Swift implementation.
"""

from __future__ import annotations

import logging
import statistics
from datetime import datetime, timezone

from blueguard_mcp.models import (
  BLEDevice,
  DeviceCategory,
  ThreatAlert,
  ThreatLevel,
)

logger = logging.getLogger("blueguard.threat")

# --- Suspicious name patterns (case-insensitive match) ---
SUSPICIOUS_NAME_KEYWORDS: list[str] = [
  "flipper", "bettercap", "ubertooth", "gattacker", "sniffle",
  "pwn", "hack", "exploit", "inject", "recon", "mirage",
]

# --- Known attack-tool service UUIDs (16-bit short forms, lowercase) ---
ATTACK_TOOL_SERVICE_UUIDS: set[str] = {
  "1337",  # Common hacking tool convention
  "dead",  # Flipper Zero custom services
  "beef",  # BeEF-related
  "feed",  # Various exploit frameworks
  "babe",  # Ubertooth-adjacent tooling
  "cafe",  # Debug/exploit services
}

# --- DFU / debug service UUIDs (16-bit short forms, lowercase) ---
DFU_DEBUG_SERVICE_UUIDS: set[str] = {
  "fe59",  # Nordic DFU
  "1530",  # Nordic Legacy DFU
  "fef5",  # Dialog Semiconductor DFU
  "180a",  # Device Information (not dangerous alone, but noted)
}


def _name_score(device: BLEDevice) -> tuple[int, str]:
  """Score based on suspicious device name patterns.

  Args:
    device: Device to evaluate.

  Returns:
    Tuple of (score_delta, reason_string). Score is 0 if no match.
  """
  if not device.name:
    return 0, ""
  lower_name = device.name.lower()
  for keyword in SUSPICIOUS_NAME_KEYWORDS:
    if keyword in lower_name:
      return 60, f"Suspicious name pattern: '{keyword}' in '{device.name}'"
  return 0, ""


def _proximity_score(device: BLEDevice) -> tuple[int, str]:
  """Score unknown devices that are very close.

  Args:
    device: Device to evaluate.

  Returns:
    Tuple of (score_delta, reason_string).
  """
  if device.category == DeviceCategory.UNKNOWN and device.rssi > -40:
    return 30, f"Unknown device at very close range (RSSI {device.rssi} dBm)"
  return 0, ""


def _rssi_variance_score(device: BLEDevice) -> tuple[int, str]:
  """Score devices with high RSSI variance (advertisement flooding).

  Args:
    device: Device to evaluate.

  Returns:
    Tuple of (score_delta, reason_string).
  """
  if len(device.rssi_history) < 5:
    return 0, ""
  variance = statistics.variance(device.rssi_history)
  if variance > 200:
    return 20, f"High RSSI variance ({variance:.1f}) — possible advertisement flood"
  return 0, ""


def _attack_service_score(device: BLEDevice) -> tuple[int, str]:
  """Score devices advertising known attack-tool service UUIDs.

  Args:
    device: Device to evaluate.

  Returns:
    Tuple of (score_delta, reason_string).
  """
  for uid in device.service_uuids:
    short = uid[4:8].lower() if len(uid) >= 8 else uid.lower()
    if short in ATTACK_TOOL_SERVICE_UUIDS:
      return 70, f"Known attack-tool service UUID: {uid}"
  return 0, ""


def _dfu_debug_score(device: BLEDevice) -> tuple[int, str]:
  """Score devices with open DFU or debug services.

  Args:
    device: Device to evaluate.

  Returns:
    Tuple of (score_delta, reason_string).
  """
  for uid in device.service_uuids:
    short = uid[4:8].lower() if len(uid) >= 8 else uid.lower()
    if short in DFU_DEBUG_SERVICE_UUIDS and short != "180a":
      return 40, f"Open DFU/debug service: {uid}"
  return 0, ""


def _writable_char_score(device: BLEDevice) -> tuple[int, str]:
  """Score devices with writable characteristics lacking authentication.

  Only meaningful after GATT interrogation populates gatt_services.

  Args:
    device: Device to evaluate.

  Returns:
    Tuple of (score_delta, reason_string).
  """
  for service in device.gatt_services:
    for char in service.characteristics:
      props_lower = [p.lower() for p in char.properties]
      if "write" in props_lower or "write-without-response" in props_lower:
        # Heuristic: if the characteristic doesn't require auth
        # (no "authenticated-signed-writes" or "indicate" pattern)
        if "authenticated-signed-writes" not in props_lower:
          return 30, (
            f"Writable characteristic without auth: "
            f"{char.uuid} on service {service.uuid}"
          )
  return 0, ""


# Ordered list of all scoring functions
_SCORE_FUNCTIONS = [
  _name_score,
  _proximity_score,
  _rssi_variance_score,
  _attack_service_score,
  _dfu_debug_score,
  _writable_char_score,
]


class ThreatEngine:
  """Analyzes BLE devices and produces threat scores and alerts.

  Attributes:
    alerts: Rolling list of generated alerts.
  """

  def __init__(self) -> None:
    self.alerts: list[ThreatAlert] = []

  def score_device(self, device: BLEDevice) -> int:
    """Compute and apply a threat score to a device.

    Runs every scoring heuristic and sums results. Also generates
    alerts for any non-zero individual scores.

    Args:
      device: Device to score.

    Returns:
      Total threat score.
    """
    total = 0
    reasons: list[str] = []

    for fn in _SCORE_FUNCTIONS:
      delta, reason = fn(device)
      if delta > 0:
        total += delta
        reasons.append(reason)

    device.threat_score = total
    device.threat_level = ThreatLevel.from_score(total)

    # Emit alerts for non-Safe devices
    if total >= 20:
      for reason in reasons:
        self._emit_alert(device, total, reason)

    return total

  def score_all(self, devices: list[BLEDevice]) -> None:
    """Score every device in a list.

    Args:
      devices: Devices to evaluate.
    """
    for device in devices:
      self.score_device(device)

  def assess_environment(
    self,
    devices: list[BLEDevice],
  ) -> dict:
    """Produce an overall environment threat assessment.

    Args:
      devices: All tracked devices.

    Returns:
      Dict with overall_score, threat_level, device_counts, top_threats.
    """
    if not devices:
      return {
        "overall_score": 0,
        "threat_level": ThreatLevel.SAFE.value,
        "total_devices": 0,
        "counts_by_category": {},
        "counts_by_threat_level": {},
        "top_threats": [],
      }

    # Re-score everything
    self.score_all(devices)

    max_score = max(d.threat_score for d in devices)
    overall_level = ThreatLevel.from_score(max_score)

    counts_by_category: dict[str, int] = {}
    counts_by_threat: dict[str, int] = {}
    for device in devices:
      cat = device.category.value
      counts_by_category[cat] = counts_by_category.get(cat, 0) + 1
      lvl = device.threat_level.value
      counts_by_threat[lvl] = counts_by_threat.get(lvl, 0) + 1

    top_threats = sorted(devices, key=lambda d: d.threat_score, reverse=True)[:5]

    return {
      "overall_score": max_score,
      "threat_level": overall_level.value,
      "total_devices": len(devices),
      "counts_by_category": counts_by_category,
      "counts_by_threat_level": counts_by_threat,
      "top_threats": [
        {
          "address": d.address,
          "name": d.name or "(unnamed)",
          "threat_score": d.threat_score,
          "threat_level": d.threat_level.value,
          "category": d.category.value,
        }
        for d in top_threats
        if d.threat_score > 0
      ],
    }

  def get_alerts(
    self,
    min_severity: ThreatLevel | None = None,
    limit: int = 20,
  ) -> list[ThreatAlert]:
    """Return recent alerts with optional severity filter.

    Args:
      min_severity: If set, only return alerts at or above this level.
      limit: Maximum number of alerts to return.

    Returns:
      List of ThreatAlert, most recent first.
    """
    filtered = self.alerts
    if min_severity is not None:
      severity_order = [
        ThreatLevel.SAFE, ThreatLevel.LOW_RISK,
        ThreatLevel.SUSPICIOUS, ThreatLevel.DANGER,
      ]
      min_idx = severity_order.index(min_severity)
      filtered = [
        a for a in filtered
        if severity_order.index(a.severity) >= min_idx
      ]
    return sorted(filtered, key=lambda a: a.timestamp, reverse=True)[:limit]

  def _emit_alert(self, device: BLEDevice, score: int, reason: str) -> None:
    """Create and store a threat alert.

    Deduplicates: won't add an alert if an identical reason + address
    already exists in the last 50 alerts.

    Args:
      device: Device that triggered the alert.
      score: Threat score at time of alert.
      reason: Human-readable explanation.
    """
    # Simple dedup: skip if same address + reason in recent alerts
    recent_keys = {
      (a.device_address, a.reason)
      for a in self.alerts[-50:]
    }
    if (device.address, reason) in recent_keys:
      return

    alert = ThreatAlert(
      timestamp=datetime.now(timezone.utc),
      device_address=device.address,
      device_name=device.name,
      severity=ThreatLevel.from_score(score),
      score=score,
      reason=reason,
    )
    self.alerts.append(alert)
    logger.warning(f"ALERT [{alert.severity.value}] {device.address}: {reason}")
