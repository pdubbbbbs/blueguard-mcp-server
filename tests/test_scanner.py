"""Tests for the BLE scanner module (unit tests that don't require hardware)."""

import platform

from blueguard_mcp.ble_scanner import BLEScanner, _classify_device
from blueguard_mcp.models import BLEDevice, DeviceCategory


class TestDeviceClassification:
  """Tests for the device classification heuristic."""

  def test_attack_tool_by_name(self):
    assert _classify_device("Flipper Zero", [], None) == DeviceCategory.ATTACK_TOOL
    assert _classify_device("bettercap-dev", [], None) == DeviceCategory.ATTACK_TOOL
    assert _classify_device("ubertooth", [], None) == DeviceCategory.ATTACK_TOOL

  def test_apple_device_by_manufacturer(self):
    result = _classify_device("Philip's iPhone", [], {0x004C: b"\x01\x02"})
    assert result == DeviceCategory.PHONE

  def test_audio_by_name(self):
    assert _classify_device("AirPods Pro", [], None) == DeviceCategory.AUDIO
    assert _classify_device("Bose Speaker", [], None) == DeviceCategory.AUDIO
    assert _classify_device("Sony Headphone", [], None) == DeviceCategory.AUDIO

  def test_tracker_by_name(self):
    assert _classify_device("Tile Mate", [], None) == DeviceCategory.TRACKER
    assert _classify_device("AirTag", [], None) == DeviceCategory.TRACKER

  def test_wearable_by_name(self):
    assert _classify_device("Apple Watch", [], None) == DeviceCategory.WEARABLE
    assert _classify_device("Fitbit Charge", [], None) == DeviceCategory.WEARABLE

  def test_health_by_service_uuid(self):
    result = _classify_device(
      "BP Monitor",
      ["00001810-0000-1000-8000-00805f9b34fb"],
      None,
    )
    assert result == DeviceCategory.HEALTH

  def test_peripheral_by_hid_uuid(self):
    result = _classify_device(
      "BT Keyboard",
      ["00001812-0000-1000-8000-00805f9b34fb"],
      None,
    )
    assert result == DeviceCategory.PERIPHERAL

  def test_unknown_for_unrecognized(self):
    assert _classify_device(None, [], None) == DeviceCategory.UNKNOWN
    assert _classify_device("some-random-device", [], None) == DeviceCategory.UNKNOWN


class TestBLEScannerState:
  """Tests for scanner state management (no hardware needed)."""

  def test_initial_state_is_empty(self):
    scanner = BLEScanner()
    assert len(scanner.devices) == 0
    assert scanner.is_monitoring is False

  def test_get_device_returns_none_for_unknown(self):
    scanner = BLEScanner()
    assert scanner.get_device("nonexistent") is None

  def test_list_devices_empty(self):
    scanner = BLEScanner()
    result = scanner.list_devices()
    assert result == []

  def test_list_devices_with_filter(self):
    scanner = BLEScanner()
    # Manually add devices to test filtering
    scanner.devices["AA:BB"] = BLEDevice(
      address="AA:BB", name="Phone", rssi=-50,
      category=DeviceCategory.PHONE,
    )
    scanner.devices["CC:DD"] = BLEDevice(
      address="CC:DD", name="Speaker", rssi=-60,
      category=DeviceCategory.AUDIO,
    )

    phones = scanner.list_devices(category_filter=DeviceCategory.PHONE)
    assert len(phones) == 1
    assert phones[0].address == "AA:BB"

  def test_list_devices_sorted_by_rssi(self):
    scanner = BLEScanner()
    scanner.devices["weak"] = BLEDevice(address="weak", name="Weak", rssi=-80)
    scanner.devices["strong"] = BLEDevice(address="strong", name="Strong", rssi=-30)

    result = scanner.list_devices(sort_by="rssi")
    assert result[0].address == "strong"

  def test_list_devices_sorted_by_name(self):
    scanner = BLEScanner()
    scanner.devices["b"] = BLEDevice(address="b", name="Bravo", rssi=-50)
    scanner.devices["a"] = BLEDevice(address="a", name="Alpha", rssi=-50)

    result = scanner.list_devices(sort_by="name")
    assert result[0].name == "Alpha"

  def test_platform_info_returns_string(self):
    info = BLEScanner.platform_info()
    assert isinstance(info, str)
    assert len(info) > 0
    system = platform.system()
    if system == "Darwin":
      assert "macOS" in info
