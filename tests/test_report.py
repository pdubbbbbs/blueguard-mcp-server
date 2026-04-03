"""Tests for the report generation module."""

from datetime import datetime, timezone

import pytest

from blueguard_mcp.models import (
  BLEDevice,
  DeviceCategory,
  ThreatAlert,
  ThreatLevel,
)
from blueguard_mcp.report import generate_report


@pytest.fixture
def sample_devices():
  """Create sample devices for report generation."""
  return [
    BLEDevice(
      address="AA:BB:CC:DD:EE:01",
      name="iPhone",
      rssi=-55,
      threat_score=0,
      threat_level=ThreatLevel.SAFE,
      category=DeviceCategory.PHONE,
      service_uuids=["1800"],
    ),
    BLEDevice(
      address="AA:BB:CC:DD:EE:02",
      name="Flipper Zero",
      rssi=-40,
      threat_score=60,
      threat_level=ThreatLevel.SUSPICIOUS,
      category=DeviceCategory.ATTACK_TOOL,
    ),
  ]


@pytest.fixture
def sample_assessment():
  """Create a sample environment assessment."""
  return {
    "overall_score": 60,
    "threat_level": "Suspicious",
    "total_devices": 2,
    "counts_by_category": {"Phone": 1, "Attack Tool": 1},
    "counts_by_threat_level": {"Safe": 1, "Suspicious": 1},
    "top_threats": [
      {
        "address": "AA:BB:CC:DD:EE:02",
        "name": "Flipper Zero",
        "threat_score": 60,
        "threat_level": "Suspicious",
        "category": "Attack Tool",
      },
    ],
  }


@pytest.fixture
def sample_alerts():
  """Create sample alerts."""
  return [
    ThreatAlert(
      timestamp=datetime(2025, 6, 1, 12, 0, 0, tzinfo=timezone.utc),
      device_address="AA:BB:CC:DD:EE:02",
      device_name="Flipper Zero",
      severity=ThreatLevel.SUSPICIOUS,
      score=60,
      reason="Suspicious name pattern: 'flipper' in 'Flipper Zero'",
    ),
  ]


class TestTextReport:
  """Tests for text report generation."""

  def test_text_report_contains_header(
    self, sample_devices, sample_assessment, sample_alerts,
  ):
    report = generate_report("text", sample_devices, sample_assessment, sample_alerts)
    assert "BlueGuard Security" in report

  def test_text_report_contains_device_info(
    self, sample_devices, sample_assessment, sample_alerts,
  ):
    report = generate_report("text", sample_devices, sample_assessment, sample_alerts)
    assert "iPhone" in report
    assert "Flipper Zero" in report

  def test_text_report_contains_threat_level(
    self, sample_devices, sample_assessment, sample_alerts,
  ):
    report = generate_report("text", sample_devices, sample_assessment, sample_alerts)
    assert "Suspicious" in report

  def test_text_report_contains_alerts(
    self, sample_devices, sample_assessment, sample_alerts,
  ):
    report = generate_report("text", sample_devices, sample_assessment, sample_alerts)
    assert "RECENT ALERTS" in report
    assert "flipper" in report.lower()

  def test_text_report_empty_devices(self):
    report = generate_report("text", [], {
      "overall_score": 0,
      "threat_level": "Safe",
      "total_devices": 0,
      "counts_by_category": {},
      "counts_by_threat_level": {},
      "top_threats": [],
    }, [])
    assert "No devices discovered" in report


class TestJSONReport:
  """Tests for JSON report generation."""

  def test_json_report_is_valid_json(
    self, sample_devices, sample_assessment, sample_alerts,
  ):
    import json
    report = generate_report("json", sample_devices, sample_assessment, sample_alerts)
    parsed = json.loads(report)
    assert "report_type" in parsed
    assert "devices" in parsed
    assert "assessment" in parsed

  def test_json_report_contains_all_devices(
    self, sample_devices, sample_assessment, sample_alerts,
  ):
    import json
    report = generate_report("json", sample_devices, sample_assessment, sample_alerts)
    parsed = json.loads(report)
    assert len(parsed["devices"]) == 2


class TestCSVReport:
  """Tests for CSV report generation."""

  def test_csv_report_has_header_row(
    self, sample_devices, sample_assessment, sample_alerts,
  ):
    report = generate_report("csv", sample_devices, sample_assessment, sample_alerts)
    lines = report.strip().split("\n")
    assert "address" in lines[0]
    assert "threat_score" in lines[0]

  def test_csv_report_has_correct_row_count(
    self, sample_devices, sample_assessment, sample_alerts,
  ):
    report = generate_report("csv", sample_devices, sample_assessment, sample_alerts)
    lines = report.strip().split("\n")
    assert len(lines) == 3  # header + 2 devices


class TestReportFormatRouting:
  """Tests for format routing and error handling."""

  def test_unknown_format_raises_value_error(
    self, sample_devices, sample_assessment, sample_alerts,
  ):
    with pytest.raises(ValueError, match="Unknown report format"):
      generate_report("xml", sample_devices, sample_assessment, sample_alerts)

  def test_case_insensitive_format(
    self, sample_devices, sample_assessment, sample_alerts,
  ):
    report = generate_report("TEXT", sample_devices, sample_assessment, sample_alerts)
    assert "BlueGuard Security" in report

    report_json = generate_report("JSON", sample_devices, sample_assessment, sample_alerts)
    assert "report_type" in report_json
