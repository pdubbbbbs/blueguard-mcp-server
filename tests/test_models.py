"""Tests for BlueGuard data models."""

from datetime import datetime, timezone

from blueguard_mcp.models import (
  Baseline,
  BaselineEntry,
  BLEDevice,
  DeviceCategory,
  GATTCharacteristic,
  GATTService,
  ThreatAlert,
  ThreatLevel,
)


class TestThreatLevel:
  """Tests for ThreatLevel enum and scoring."""

  def test_safe_range(self):
    assert ThreatLevel.from_score(0) == ThreatLevel.SAFE
    assert ThreatLevel.from_score(19) == ThreatLevel.SAFE

  def test_low_risk_range(self):
    assert ThreatLevel.from_score(20) == ThreatLevel.LOW_RISK
    assert ThreatLevel.from_score(49) == ThreatLevel.LOW_RISK

  def test_suspicious_range(self):
    assert ThreatLevel.from_score(50) == ThreatLevel.SUSPICIOUS
    assert ThreatLevel.from_score(79) == ThreatLevel.SUSPICIOUS

  def test_danger_range(self):
    assert ThreatLevel.from_score(80) == ThreatLevel.DANGER
    assert ThreatLevel.from_score(200) == ThreatLevel.DANGER


class TestBLEDevice:
  """Tests for BLEDevice dataclass."""

  def test_default_construction(self):
    device = BLEDevice(address="AA:BB:CC:DD:EE:FF", name="Test", rssi=-50)
    assert device.address == "AA:BB:CC:DD:EE:FF"
    assert device.name == "Test"
    assert device.rssi == -50
    assert device.threat_score == 0
    assert device.threat_level == ThreatLevel.SAFE
    assert device.category == DeviceCategory.UNKNOWN
    assert device.advertisement_count == 1

  def test_update_seen_increments_count(self):
    device = BLEDevice(address="AA:BB:CC:DD:EE:FF", name="Test", rssi=-50)
    device.update_seen(-45)
    assert device.advertisement_count == 2
    assert device.rssi == -45
    assert len(device.rssi_history) == 1

  def test_to_dict_serializes_all_fields(self):
    device = BLEDevice(
      address="AA:BB:CC:DD:EE:FF",
      name="TestDevice",
      rssi=-60,
      service_uuids=["1800", "180a"],
    )
    data = device.to_dict()
    assert data["address"] == "AA:BB:CC:DD:EE:FF"
    assert data["name"] == "TestDevice"
    assert data["rssi"] == -60
    assert data["service_uuids"] == ["1800", "180a"]
    assert data["threat_level"] == "Safe"
    assert data["category"] == "Unknown"

  def test_to_dict_encodes_manufacturer_data(self):
    device = BLEDevice(
      address="AA:BB:CC:DD:EE:FF",
      name="Test",
      rssi=-50,
      manufacturer_data={0x004C: b"\x01\x02\x03"},
    )
    data = device.to_dict()
    assert data["manufacturer_data"] is not None
    assert "76" in data["manufacturer_data"]  # 0x004C = 76

  def test_to_summary_returns_compact_format(self):
    device = BLEDevice(address="AA:BB:CC:DD:EE:FF", name=None, rssi=-70)
    summary = device.to_summary()
    assert summary["name"] == "(unnamed)"
    assert summary["rssi"] == -70
    assert "gatt_services" not in summary


class TestBaseline:
  """Tests for Baseline serialization round-trip."""

  def test_round_trip_serialization(self):
    baseline = Baseline(
      name="test-office",
      created=datetime(2025, 6, 1, 12, 0, 0, tzinfo=timezone.utc),
      devices=[
        BaselineEntry(
          address="AA:BB:CC:DD:EE:FF",
          name="Phone",
          rssi=-55,
          service_uuids=["1800"],
        ),
      ],
      trusted_addresses={"AA:BB:CC:DD:EE:FF"},
    )

    data = baseline.to_dict()
    restored = Baseline.from_dict(data)

    assert restored.name == "test-office"
    assert len(restored.devices) == 1
    assert restored.devices[0].address == "AA:BB:CC:DD:EE:FF"
    assert "AA:BB:CC:DD:EE:FF" in restored.trusted_addresses

  def test_baseline_entry_from_dict_handles_missing_fields(self):
    entry = BaselineEntry.from_dict({"address": "XX:YY:ZZ"})
    assert entry.address == "XX:YY:ZZ"
    assert entry.name is None
    assert entry.rssi == 0
    assert entry.service_uuids == []


class TestThreatAlert:
  """Tests for ThreatAlert serialization."""

  def test_to_dict_includes_all_fields(self):
    alert = ThreatAlert(
      timestamp=datetime(2025, 6, 1, 12, 0, 0, tzinfo=timezone.utc),
      device_address="AA:BB:CC:DD:EE:FF",
      device_name="Flipper",
      severity=ThreatLevel.DANGER,
      score=80,
      reason="Suspicious name pattern",
    )
    data = alert.to_dict()
    assert data["severity"] == "Danger"
    assert data["score"] == 80
    assert data["device_name"] == "Flipper"
