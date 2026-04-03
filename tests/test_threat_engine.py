"""Tests for the BlueGuard threat analysis engine."""

from blueguard_mcp.models import (
  BLEDevice,
  DeviceCategory,
  GATTCharacteristic,
  GATTService,
  ThreatLevel,
)
from blueguard_mcp.threat_engine import ThreatEngine


class TestNameScoring:
  """Tests for suspicious name detection."""

  def test_flipper_in_name_scores_60(self):
    engine = ThreatEngine()
    device = BLEDevice(address="AA:BB", name="Flipper Zero", rssi=-50)
    score = engine.score_device(device)
    assert score >= 60
    assert device.threat_level in (ThreatLevel.SUSPICIOUS, ThreatLevel.DANGER)

  def test_bettercap_in_name_scores_60(self):
    engine = ThreatEngine()
    device = BLEDevice(address="AA:BB", name="bettercap-ble", rssi=-50)
    score = engine.score_device(device)
    assert score >= 60

  def test_normal_name_scores_zero(self):
    engine = ThreatEngine()
    device = BLEDevice(address="AA:BB", name="iPhone", rssi=-60)
    score = engine.score_device(device)
    assert score == 0

  def test_none_name_scores_zero(self):
    engine = ThreatEngine()
    device = BLEDevice(address="AA:BB", name=None, rssi=-70)
    score = engine.score_device(device)
    assert score == 0

  def test_case_insensitive_matching(self):
    engine = ThreatEngine()
    device = BLEDevice(address="AA:BB", name="FLIPPER_DEVICE", rssi=-50)
    score = engine.score_device(device)
    assert score >= 60


class TestProximityScoring:
  """Tests for close-range unknown device detection."""

  def test_unknown_very_close_scores_30(self):
    engine = ThreatEngine()
    device = BLEDevice(
      address="AA:BB", name=None, rssi=-35,
      category=DeviceCategory.UNKNOWN,
    )
    score = engine.score_device(device)
    assert score >= 30

  def test_known_device_close_does_not_trigger(self):
    engine = ThreatEngine()
    device = BLEDevice(
      address="AA:BB", name="My AirPods", rssi=-30,
      category=DeviceCategory.AUDIO,
    )
    score = engine.score_device(device)
    assert score == 0

  def test_unknown_device_far_away_does_not_trigger(self):
    engine = ThreatEngine()
    device = BLEDevice(
      address="AA:BB", name=None, rssi=-70,
      category=DeviceCategory.UNKNOWN,
    )
    score = engine.score_device(device)
    assert score == 0


class TestRSSIVarianceScoring:
  """Tests for advertisement flood detection."""

  def test_high_variance_scores_20(self):
    engine = ThreatEngine()
    device = BLEDevice(
      address="AA:BB", name="Suspicious", rssi=-50,
      rssi_history=[-30, -80, -35, -75, -40, -70, -32],
    )
    score = engine.score_device(device)
    assert score >= 20

  def test_stable_rssi_does_not_trigger(self):
    engine = ThreatEngine()
    device = BLEDevice(
      address="AA:BB", name="Stable", rssi=-50,
      rssi_history=[-50, -51, -49, -50, -52, -48],
    )
    score = engine.score_device(device)
    assert score == 0

  def test_too_few_samples_does_not_trigger(self):
    engine = ThreatEngine()
    device = BLEDevice(
      address="AA:BB", name="Few", rssi=-50,
      rssi_history=[-30, -80],
    )
    score = engine.score_device(device)
    assert score == 0


class TestAttackServiceScoring:
  """Tests for known attack-tool service UUID detection."""

  def test_attack_uuid_scores_70(self):
    engine = ThreatEngine()
    device = BLEDevice(
      address="AA:BB", name="Unknown", rssi=-50,
      service_uuids=["00001337-0000-1000-8000-00805f9b34fb"],
    )
    score = engine.score_device(device)
    assert score >= 70

  def test_normal_uuid_does_not_trigger(self):
    engine = ThreatEngine()
    device = BLEDevice(
      address="AA:BB", name="Phone", rssi=-50,
      service_uuids=["00001800-0000-1000-8000-00805f9b34fb"],
    )
    score = engine.score_device(device)
    assert score == 0


class TestDFUDebugScoring:
  """Tests for DFU/debug service detection."""

  def test_nordic_dfu_scores_40(self):
    engine = ThreatEngine()
    device = BLEDevice(
      address="AA:BB", name="IoT Device", rssi=-50,
      service_uuids=["0000fe59-0000-1000-8000-00805f9b34fb"],
    )
    score = engine.score_device(device)
    assert score >= 40


class TestWritableCharScoring:
  """Tests for writable characteristic detection."""

  def test_writable_without_auth_scores_30(self):
    engine = ThreatEngine()
    device = BLEDevice(
      address="AA:BB", name="Gadget", rssi=-50,
      gatt_services=[
        GATTService(
          uuid="0000fff0-0000-1000-8000-00805f9b34fb",
          characteristics=[
            GATTCharacteristic(
              uuid="0000fff1-0000-1000-8000-00805f9b34fb",
              handle=10,
              properties=["write", "read"],
            ),
          ],
        ),
      ],
    )
    score = engine.score_device(device)
    assert score >= 30

  def test_authenticated_write_does_not_trigger(self):
    engine = ThreatEngine()
    device = BLEDevice(
      address="AA:BB", name="SecureGadget", rssi=-50,
      gatt_services=[
        GATTService(
          uuid="0000fff0-0000-1000-8000-00805f9b34fb",
          characteristics=[
            GATTCharacteristic(
              uuid="0000fff1-0000-1000-8000-00805f9b34fb",
              handle=10,
              properties=["write", "read", "authenticated-signed-writes"],
            ),
          ],
        ),
      ],
    )
    score = engine.score_device(device)
    assert score == 0


class TestCombinedScoring:
  """Tests for multiple threat signals stacking."""

  def test_flipper_close_stacks_to_danger(self):
    engine = ThreatEngine()
    device = BLEDevice(
      address="AA:BB", name="Flipper Zero", rssi=-30,
      category=DeviceCategory.UNKNOWN,
      service_uuids=["00001337-0000-1000-8000-00805f9b34fb"],
    )
    score = engine.score_device(device)
    # name(60) + proximity(30) + attack_uuid(70) = 160
    assert score >= 160
    assert device.threat_level == ThreatLevel.DANGER


class TestEnvironmentAssessment:
  """Tests for the overall environment assessment."""

  def test_empty_environment_is_safe(self):
    engine = ThreatEngine()
    result = engine.assess_environment([])
    assert result["overall_score"] == 0
    assert result["threat_level"] == "Safe"
    assert result["total_devices"] == 0

  def test_assessment_uses_max_device_score(self):
    engine = ThreatEngine()
    devices = [
      BLEDevice(address="AA:BB", name="Phone", rssi=-60),
      BLEDevice(address="CC:DD", name="Flipper Zero", rssi=-50),
    ]
    result = engine.assess_environment(devices)
    assert result["overall_score"] >= 60
    assert result["threat_level"] in ("Suspicious", "Danger")

  def test_top_threats_only_includes_nonzero(self):
    engine = ThreatEngine()
    devices = [
      BLEDevice(address="AA:BB", name="Safe Phone", rssi=-60),
    ]
    result = engine.assess_environment(devices)
    assert len(result["top_threats"]) == 0


class TestAlerts:
  """Tests for alert generation and filtering."""

  def test_alerts_generated_for_suspicious_device(self):
    engine = ThreatEngine()
    device = BLEDevice(address="AA:BB", name="Flipper", rssi=-50)
    engine.score_device(device)
    assert len(engine.alerts) > 0
    assert engine.alerts[0].device_address == "AA:BB"

  def test_alerts_not_generated_for_safe_device(self):
    engine = ThreatEngine()
    device = BLEDevice(address="AA:BB", name="iPhone", rssi=-60)
    engine.score_device(device)
    assert len(engine.alerts) == 0

  def test_get_alerts_respects_severity_filter(self):
    engine = ThreatEngine()
    # Generate a low-risk alert
    device_low = BLEDevice(
      address="AA:BB", name=None, rssi=-35,
      category=DeviceCategory.UNKNOWN,
    )
    engine.score_device(device_low)
    # Generate a danger alert
    device_danger = BLEDevice(
      address="CC:DD", name="Flipper Zero", rssi=-50,
    )
    engine.score_device(device_danger)

    danger_only = engine.get_alerts(min_severity=ThreatLevel.SUSPICIOUS)
    assert all(
      a.severity in (ThreatLevel.SUSPICIOUS, ThreatLevel.DANGER)
      for a in danger_only
    )

  def test_get_alerts_respects_limit(self):
    engine = ThreatEngine()
    for i in range(30):
      device = BLEDevice(address=f"ADDR:{i}", name="Flipper", rssi=-50)
      engine.score_device(device)

    limited = engine.get_alerts(limit=5)
    assert len(limited) <= 5

  def test_duplicate_alerts_are_suppressed(self):
    engine = ThreatEngine()
    device = BLEDevice(address="AA:BB", name="Flipper", rssi=-50)
    engine.score_device(device)
    count_first = len(engine.alerts)
    # Re-score same device
    engine.score_device(device)
    assert len(engine.alerts) == count_first  # No new alerts
