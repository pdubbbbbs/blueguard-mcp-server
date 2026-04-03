"""Tests for the baseline management system."""

import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

from blueguard_mcp.baseline import BaselineManager
from blueguard_mcp.models import BLEDevice, DeviceCategory


@pytest.fixture
def temp_baselines_dir(tmp_path):
  """Create a temporary directory for baseline storage."""
  baselines_dir = tmp_path / "baselines"
  baselines_dir.mkdir()
  return baselines_dir


@pytest.fixture
def manager(temp_baselines_dir):
  """Create a BaselineManager using a temp directory."""
  return BaselineManager(baselines_dir=temp_baselines_dir)


@pytest.fixture
def sample_devices():
  """Create a list of sample BLE devices."""
  return [
    BLEDevice(
      address="AA:BB:CC:DD:EE:01",
      name="iPhone",
      rssi=-55,
      service_uuids=["1800", "180a"],
      category=DeviceCategory.PHONE,
    ),
    BLEDevice(
      address="AA:BB:CC:DD:EE:02",
      name="AirPods Pro",
      rssi=-40,
      service_uuids=["1800"],
      category=DeviceCategory.AUDIO,
    ),
    BLEDevice(
      address="AA:BB:CC:DD:EE:03",
      name=None,
      rssi=-75,
      category=DeviceCategory.UNKNOWN,
    ),
  ]


class TestBaselineCreation:
  """Tests for creating baselines."""

  def test_create_baseline_stores_file(self, manager, sample_devices):
    baseline = manager.create("test-office", sample_devices)
    assert baseline.name == "test-office"
    assert len(baseline.devices) == 3
    # File should exist
    files = list(manager.baselines_dir.glob("*.json"))
    assert len(files) == 1

  def test_create_baseline_sanitizes_name(self, manager, sample_devices):
    manager.create("my office / room #3", sample_devices)
    files = list(manager.baselines_dir.glob("*.json"))
    assert len(files) == 1
    # No slashes or special chars in filename
    assert "/" not in files[0].name


class TestBaselineLoading:
  """Tests for loading baselines from disk."""

  def test_load_existing_baseline(self, manager, sample_devices):
    manager.create("test-load", sample_devices)
    loaded = manager.load("test-load")
    assert loaded is not None
    assert loaded.name == "test-load"
    assert len(loaded.devices) == 3

  def test_load_nonexistent_returns_none(self, manager):
    assert manager.load("does-not-exist") is None

  def test_load_corrupt_file_returns_none(self, manager):
    corrupt_path = manager.baselines_dir / "corrupt.json"
    corrupt_path.write_text("not valid json{{{", encoding="utf-8")
    assert manager.load("corrupt") is None


class TestBaselineListing:
  """Tests for listing all baselines."""

  def test_list_empty_dir(self, manager):
    result = manager.list_all()
    assert result == []

  def test_list_multiple_baselines(self, manager, sample_devices):
    manager.create("baseline-1", sample_devices)
    manager.create("baseline-2", sample_devices[:1])
    result = manager.list_all()
    assert len(result) == 2
    names = {b["name"] for b in result}
    assert "baseline-1" in names
    assert "baseline-2" in names

  def test_list_includes_device_counts(self, manager, sample_devices):
    manager.create("counted", sample_devices)
    result = manager.list_all()
    assert result[0]["device_count"] == 3


class TestBaselineComparison:
  """Tests for comparing current state against a baseline."""

  def test_compare_identical_environment(self, manager, sample_devices):
    manager.create("identical", sample_devices)
    result = manager.compare("identical", sample_devices)
    assert result is not None
    assert result["new_device_count"] == 0
    assert result["missing_device_count"] == 0
    assert result["matched_count"] == 3

  def test_compare_detects_new_device(self, manager, sample_devices):
    manager.create("original", sample_devices[:2])
    result = manager.compare("original", sample_devices)
    assert result is not None
    assert result["new_device_count"] == 1
    assert result["new_devices"][0]["address"] == "AA:BB:CC:DD:EE:03"

  def test_compare_detects_missing_device(self, manager, sample_devices):
    manager.create("full", sample_devices)
    result = manager.compare("full", sample_devices[:1])
    assert result is not None
    assert result["missing_device_count"] == 2

  def test_compare_detects_name_change(self, manager, sample_devices):
    manager.create("before-rename", sample_devices)
    # Simulate name change
    changed_devices = [
      BLEDevice(
        address="AA:BB:CC:DD:EE:01",
        name="New iPhone Name",
        rssi=-55,
        service_uuids=["1800", "180a"],
      ),
      sample_devices[1],
      sample_devices[2],
    ]
    result = manager.compare("before-rename", changed_devices)
    assert result is not None
    assert result["changed_device_count"] >= 1

  def test_compare_detects_rssi_shift(self, manager, sample_devices):
    manager.create("before-move", sample_devices)
    moved_devices = [
      BLEDevice(
        address="AA:BB:CC:DD:EE:01",
        name="iPhone",
        rssi=-20,  # Was -55, delta = 35 > 20
        service_uuids=["1800", "180a"],
      ),
      sample_devices[1],
      sample_devices[2],
    ]
    result = manager.compare("before-move", moved_devices)
    assert result is not None
    assert result["changed_device_count"] >= 1

  def test_compare_nonexistent_baseline_returns_none(self, manager, sample_devices):
    assert manager.compare("nope", sample_devices) is None


class TestTrustedDevices:
  """Tests for trusted device management."""

  def test_add_trusted_device(self, manager, sample_devices):
    manager.create("trusted-test", sample_devices)
    success = manager.add_trusted("trusted-test", "AA:BB:CC:DD:EE:01")
    assert success is True

    loaded = manager.load("trusted-test")
    assert loaded is not None
    assert "AA:BB:CC:DD:EE:01" in loaded.trusted_addresses

  def test_add_trusted_to_nonexistent_baseline(self, manager):
    success = manager.add_trusted("nope", "AA:BB")
    assert success is False

  def test_trusted_devices_persist_across_loads(self, manager, sample_devices):
    manager.create("persist-test", sample_devices)
    manager.add_trusted("persist-test", "AA:BB:CC:DD:EE:01")
    manager.add_trusted("persist-test", "AA:BB:CC:DD:EE:02")

    loaded = manager.load("persist-test")
    assert loaded is not None
    assert len(loaded.trusted_addresses) == 2
