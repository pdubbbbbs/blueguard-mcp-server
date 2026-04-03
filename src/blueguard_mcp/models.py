"""Data models for BlueGuard BLE security scanning."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class ThreatLevel(str, Enum):
  """Device threat classification levels."""

  SAFE = "Safe"
  LOW_RISK = "Low Risk"
  SUSPICIOUS = "Suspicious"
  DANGER = "Danger"

  @classmethod
  def from_score(cls, score: int) -> ThreatLevel:
    """Derive threat level from a numeric score.

    Args:
      score: Numeric threat score (0+).

    Returns:
      Corresponding ThreatLevel enum value.
    """
    if score >= 80:
      return cls.DANGER
    if score >= 50:
      return cls.SUSPICIOUS
    if score >= 20:
      return cls.LOW_RISK
    return cls.SAFE


class DeviceCategory(str, Enum):
  """Known BLE device categories."""

  UNKNOWN = "Unknown"
  PHONE = "Phone"
  AUDIO = "Audio"
  WEARABLE = "Wearable"
  TRACKER = "Tracker"
  BEACON = "Beacon"
  PERIPHERAL = "Peripheral"
  HEALTH = "Health"
  ATTACK_TOOL = "Attack Tool"
  IOT = "IoT"


@dataclass
class GATTCharacteristic:
  """A single GATT characteristic discovered on a device."""

  uuid: str
  handle: int
  properties: list[str]
  description: str = ""


@dataclass
class GATTService:
  """A GATT service discovered on a device."""

  uuid: str
  description: str = ""
  characteristics: list[GATTCharacteristic] = field(default_factory=list)


@dataclass
class BLEDevice:
  """Represents a discovered BLE device with threat analysis metadata."""

  address: str
  name: str | None
  rssi: int
  manufacturer_data: dict[int, bytes] | None = None
  service_uuids: list[str] = field(default_factory=list)
  first_seen: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
  last_seen: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
  advertisement_count: int = 1
  threat_score: int = 0
  threat_level: ThreatLevel = ThreatLevel.SAFE
  category: DeviceCategory = DeviceCategory.UNKNOWN
  gatt_services: list[GATTService] = field(default_factory=list)
  rssi_history: list[int] = field(default_factory=list)

  def update_seen(self, rssi: int) -> None:
    """Update last-seen time, RSSI, and advertisement count.

    Args:
      rssi: Latest RSSI reading.
    """
    self.last_seen = datetime.now(timezone.utc)
    self.rssi = rssi
    self.rssi_history.append(rssi)
    self.advertisement_count += 1

  def to_dict(self) -> dict[str, Any]:
    """Serialize to a plain dict for JSON output.

    Returns:
      Dict representation suitable for JSON serialization.
    """
    manufacturer_encoded: dict[str, str] | None = None
    if self.manufacturer_data:
      manufacturer_encoded = {
        str(k): base64.b64encode(v).decode("ascii")
        for k, v in self.manufacturer_data.items()
      }

    return {
      "address": self.address,
      "name": self.name,
      "rssi": self.rssi,
      "manufacturer_data": manufacturer_encoded,
      "service_uuids": self.service_uuids,
      "first_seen": self.first_seen.isoformat(),
      "last_seen": self.last_seen.isoformat(),
      "advertisement_count": self.advertisement_count,
      "threat_score": self.threat_score,
      "threat_level": self.threat_level.value,
      "category": self.category.value,
      "gatt_services": [
        {
          "uuid": svc.uuid,
          "description": svc.description,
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
        for svc in self.gatt_services
      ],
    }

  def to_summary(self) -> dict[str, Any]:
    """Compact summary for list views.

    Returns:
      Minimal dict with key identification and threat fields.
    """
    return {
      "address": self.address,
      "name": self.name or "(unnamed)",
      "rssi": self.rssi,
      "threat_score": self.threat_score,
      "threat_level": self.threat_level.value,
      "category": self.category.value,
      "advertisement_count": self.advertisement_count,
    }


@dataclass
class ThreatAlert:
  """A threat alert raised during scanning or analysis."""

  timestamp: datetime
  device_address: str
  device_name: str | None
  severity: ThreatLevel
  score: int
  reason: str

  def to_dict(self) -> dict[str, Any]:
    """Serialize to dict.

    Returns:
      Dict representation.
    """
    return {
      "timestamp": self.timestamp.isoformat(),
      "device_address": self.device_address,
      "device_name": self.device_name,
      "severity": self.severity.value,
      "score": self.score,
      "reason": self.reason,
    }


@dataclass
class BaselineEntry:
  """A device snapshot stored in a baseline."""

  address: str
  name: str | None
  rssi: int
  service_uuids: list[str] = field(default_factory=list)

  def to_dict(self) -> dict[str, Any]:
    """Serialize to dict.

    Returns:
      Dict representation.
    """
    return {
      "address": self.address,
      "name": self.name,
      "rssi": self.rssi,
      "service_uuids": self.service_uuids,
    }

  @classmethod
  def from_dict(cls, data: dict[str, Any]) -> BaselineEntry:
    """Deserialize from dict.

    Args:
      data: Dict previously produced by to_dict().

    Returns:
      Reconstructed BaselineEntry.
    """
    return cls(
      address=data["address"],
      name=data.get("name"),
      rssi=data.get("rssi", 0),
      service_uuids=data.get("service_uuids", []),
    )


@dataclass
class Baseline:
  """A named environment baseline containing a snapshot of visible devices."""

  name: str
  created: datetime
  devices: list[BaselineEntry] = field(default_factory=list)
  trusted_addresses: set[str] = field(default_factory=set)

  def to_dict(self) -> dict[str, Any]:
    """Serialize to dict for JSON storage.

    Returns:
      Dict representation.
    """
    return {
      "name": self.name,
      "created": self.created.isoformat(),
      "devices": [d.to_dict() for d in self.devices],
      "trusted_addresses": sorted(self.trusted_addresses),
    }

  @classmethod
  def from_dict(cls, data: dict[str, Any]) -> Baseline:
    """Deserialize from dict.

    Args:
      data: Dict previously produced by to_dict().

    Returns:
      Reconstructed Baseline.
    """
    return cls(
      name=data["name"],
      created=datetime.fromisoformat(data["created"]),
      devices=[BaselineEntry.from_dict(d) for d in data.get("devices", [])],
      trusted_addresses=set(data.get("trusted_addresses", [])),
    )
