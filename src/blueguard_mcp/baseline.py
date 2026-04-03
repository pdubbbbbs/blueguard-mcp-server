"""Baseline management for BLE environment snapshots.

Baselines capture the set of visible BLE devices at a point in time,
enabling comparison to detect new, missing, or changed devices later.
Stored as JSON files in ~/.blueguard/baselines/.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from blueguard_mcp.models import Baseline, BaselineEntry, BLEDevice

logger = logging.getLogger("blueguard.baseline")

DEFAULT_BASELINES_DIR = Path.home() / ".blueguard" / "baselines"


class BaselineManager:
  """Manages creation, storage, comparison, and retrieval of baselines.

  Attributes:
    baselines_dir: Filesystem path where baseline JSON files are stored.
  """

  def __init__(self, baselines_dir: Path | None = None) -> None:
    self.baselines_dir = baselines_dir or DEFAULT_BASELINES_DIR
    self.baselines_dir.mkdir(parents=True, exist_ok=True)

  def _path_for(self, name: str) -> Path:
    """Return the file path for a named baseline.

    Args:
      name: Baseline name (sanitized for use as a filename).

    Returns:
      Path to the baseline JSON file.
    """
    safe_name = "".join(
      c if c.isalnum() or c in "-_" else "_" for c in name
    )
    return self.baselines_dir / f"{safe_name}.json"

  def create(self, name: str, devices: list[BLEDevice]) -> Baseline:
    """Create and save a new baseline from a list of devices.

    Args:
      name: Human-readable name for the baseline.
      devices: Current set of visible BLE devices.

    Returns:
      The newly created Baseline.
    """
    entries = [
      BaselineEntry(
        address=d.address,
        name=d.name,
        rssi=d.rssi,
        service_uuids=list(d.service_uuids),
      )
      for d in devices
    ]

    baseline = Baseline(
      name=name,
      created=datetime.now(timezone.utc),
      devices=entries,
    )

    self._save(baseline)
    logger.info(f"Baseline '{name}' created with {len(entries)} devices")
    return baseline

  def load(self, name: str) -> Baseline | None:
    """Load a baseline from disk by name.

    Args:
      name: Baseline name.

    Returns:
      Baseline if found, else None.
    """
    path = self._path_for(name)
    if not path.exists():
      return None

    try:
      data = json.loads(path.read_text(encoding="utf-8"))
      return Baseline.from_dict(data)
    except (json.JSONDecodeError, KeyError) as exc:
      logger.error(f"Failed to load baseline '{name}': {exc}")
      return None

  def list_all(self) -> list[dict[str, Any]]:
    """List all saved baselines with summary info.

    Returns:
      List of dicts with name, created timestamp, device_count, and file path.
    """
    results: list[dict[str, Any]] = []
    for path in sorted(self.baselines_dir.glob("*.json")):
      try:
        data = json.loads(path.read_text(encoding="utf-8"))
        results.append({
          "name": data.get("name", path.stem),
          "created": data.get("created", "unknown"),
          "device_count": len(data.get("devices", [])),
          "trusted_count": len(data.get("trusted_addresses", [])),
          "file": str(path),
        })
      except (json.JSONDecodeError, KeyError):
        logger.warning(f"Skipping corrupt baseline file: {path}")
    return results

  def compare(
    self,
    name: str,
    current_devices: list[BLEDevice],
  ) -> dict[str, Any] | None:
    """Compare current devices against a saved baseline.

    Args:
      name: Baseline name to compare against.
      current_devices: Current set of visible BLE devices.

    Returns:
      Comparison result dict, or None if baseline not found.
    """
    baseline = self.load(name)
    if baseline is None:
      return None

    baseline_addrs = {d.address for d in baseline.devices}
    current_addrs = {d.address for d in current_devices}

    # Build lookup maps
    baseline_map = {d.address: d for d in baseline.devices}
    current_map = {d.address: d for d in current_devices}

    new_addrs = current_addrs - baseline_addrs
    missing_addrs = baseline_addrs - current_addrs
    common_addrs = baseline_addrs & current_addrs

    new_devices = [
      current_map[a].to_summary()
      for a in sorted(new_addrs)
    ]
    missing_devices = [
      baseline_map[a].to_dict()
      for a in sorted(missing_addrs)
    ]

    changed_devices: list[dict[str, Any]] = []
    for addr in sorted(common_addrs):
      bl_dev = baseline_map[addr]
      cur_dev = current_map[addr]
      changes: dict[str, Any] = {"address": addr}
      changed = False

      if bl_dev.name != cur_dev.name:
        changes["name_changed"] = {"from": bl_dev.name, "to": cur_dev.name}
        changed = True

      rssi_delta = abs((cur_dev.rssi or 0) - (bl_dev.rssi or 0))
      if rssi_delta > 20:
        changes["rssi_changed"] = {
          "from": bl_dev.rssi,
          "to": cur_dev.rssi,
          "delta": rssi_delta,
        }
        changed = True

      new_uuids = set(cur_dev.service_uuids) - set(bl_dev.service_uuids)
      if new_uuids:
        changes["new_service_uuids"] = sorted(new_uuids)
        changed = True

      if changed:
        changed_devices.append(changes)

    is_trusted_only_new = all(
      addr in baseline.trusted_addresses for addr in new_addrs
    ) if new_addrs else True

    return {
      "baseline_name": name,
      "baseline_created": baseline.created.isoformat(),
      "baseline_device_count": len(baseline.devices),
      "current_device_count": len(current_devices),
      "new_devices": new_devices,
      "new_device_count": len(new_devices),
      "missing_devices": missing_devices,
      "missing_device_count": len(missing_devices),
      "changed_devices": changed_devices,
      "changed_device_count": len(changed_devices),
      "matched_count": len(common_addrs) - len(changed_devices),
      "all_new_are_trusted": is_trusted_only_new,
    }

  def add_trusted(self, baseline_name: str, device_address: str) -> bool:
    """Mark a device as trusted in a baseline.

    Args:
      baseline_name: Name of the baseline to modify.
      device_address: Address to add to the trusted set.

    Returns:
      True if the baseline was found and updated, False otherwise.
    """
    baseline = self.load(baseline_name)
    if baseline is None:
      return False

    baseline.trusted_addresses.add(device_address)
    self._save(baseline)
    logger.info(f"Marked {device_address} as trusted in '{baseline_name}'")
    return True

  def _save(self, baseline: Baseline) -> None:
    """Write a baseline to disk.

    Args:
      baseline: Baseline to persist.
    """
    path = self._path_for(baseline.name)
    path.write_text(
      json.dumps(baseline.to_dict(), indent=2, ensure_ascii=False),
      encoding="utf-8",
    )
