"""BLE scanning engine using bleak.

Provides async scanning, device tracking across multiple scans,
GATT interrogation, and continuous background monitoring.
"""

from __future__ import annotations

import asyncio
import logging
import platform
from datetime import datetime, timezone
from typing import Callable

from bleak import BleakClient, BleakScanner
from bleak.backends.device import BLEDevice as BleakDevice
from bleak.backends.scanner import AdvertisementData

from blueguard_mcp.models import (
  BLEDevice,
  DeviceCategory,
  GATTCharacteristic,
  GATTService,
)

logger = logging.getLogger("blueguard.scanner")

# Well-known GATT service UUID prefixes (16-bit short forms)
GATT_SERVICE_NAMES: dict[str, str] = {
  "1800": "Generic Access",
  "1801": "Generic Attribute",
  "180a": "Device Information",
  "180d": "Heart Rate",
  "180f": "Battery Service",
  "1810": "Blood Pressure",
  "1812": "Human Interface Device",
  "1816": "Cycling Speed and Cadence",
  "181c": "User Data",
  "fe9f": "Google Nearby",
  "fd6f": "Apple Exposure Notification",
  "fef3": "Apple Continuity",
}


def _short_uuid(uuid: str) -> str:
  """Extract the 16-bit short form from a UUID string.

  Handles both full 128-bit UUIDs (0000XXXX-0000-...) and bare 4-char
  short forms.

  Args:
    uuid: UUID string in any format.

  Returns:
    Lowercase 4-character short UUID.
  """
  if len(uuid) >= 8 and uuid[4] != "-":
    return uuid[4:8].lower()
  return uuid[:4].lower()


def _classify_device(
  name: str | None,
  service_uuids: list[str],
  manufacturer_data: dict[int, bytes] | None,
) -> DeviceCategory:
  """Classify a device into a category based on available metadata.

  Args:
    name: Advertised device name (may be None).
    service_uuids: List of advertised service UUIDs.
    manufacturer_data: Manufacturer-specific advertisement data.

  Returns:
    Best-guess DeviceCategory.
  """
  lower_name = (name or "").lower()

  # Attack tool keywords
  attack_keywords = [
    "flipper", "bettercap", "ubertooth", "gattacker",
    "sniffle", "pwn", "hack", "exploit", "inject", "recon", "mirage",
  ]
  if any(kw in lower_name for kw in attack_keywords):
    return DeviceCategory.ATTACK_TOOL

  # Apple devices (manufacturer ID 0x004C)
  if manufacturer_data and 0x004C in manufacturer_data:
    if any(uid.lower().startswith("fd6f") for uid in service_uuids):
      return DeviceCategory.PHONE
    return DeviceCategory.PHONE

  # Audio-related names / services
  audio_keywords = ["airpod", "beats", "speaker", "headphone", "earphone", "buds", "bose", "sony"]
  if any(kw in lower_name for kw in audio_keywords):
    return DeviceCategory.AUDIO

  # Trackers
  tracker_keywords = ["tile", "airtag", "smarttag", "chipolo", "findmy"]
  if any(kw in lower_name for kw in tracker_keywords):
    return DeviceCategory.TRACKER

  # Wearables
  wearable_keywords = ["watch", "band", "fitbit", "garmin", "oura", "whoop"]
  if any(kw in lower_name for kw in wearable_keywords):
    return DeviceCategory.WEARABLE

  # Health services
  health_uuids = {"180d", "1810"}
  if any(_short_uuid(uid) in health_uuids for uid in service_uuids):
    return DeviceCategory.HEALTH

  # HID / peripherals
  if any(_short_uuid(uid) == "1812" for uid in service_uuids):
    return DeviceCategory.PERIPHERAL

  # Beacons (iBeacon / Eddystone patterns)
  if lower_name.startswith("beacon") or "eddystone" in lower_name:
    return DeviceCategory.BEACON

  return DeviceCategory.UNKNOWN


class BLEScanner:
  """Stateful BLE scanner that tracks devices across scans.

  Attributes:
    devices: Map of address -> BLEDevice for all discovered devices.
    is_monitoring: Whether continuous background scanning is active.
  """

  def __init__(self) -> None:
    self.devices: dict[str, BLEDevice] = {}
    self.is_monitoring: bool = False
    self._monitor_task: asyncio.Task | None = None  # type: ignore[type-arg]
    self._alert_callback: Callable | None = None

  async def scan(
    self,
    duration: float = 10.0,
    min_rssi: int = -90,
  ) -> list[BLEDevice]:
    """Perform a BLE scan and return discovered devices.

    Updates internal device state — devices seen again get their
    advertisement count and RSSI history updated.

    Args:
      duration: Scan duration in seconds.
      min_rssi: Minimum RSSI threshold; weaker signals are ignored.

    Returns:
      List of BLEDevice objects discovered in this scan.

    Raises:
      RuntimeError: If Bluetooth is unavailable or powered off.
    """
    logger.info(f"Starting BLE scan: duration={duration}s, min_rssi={min_rssi}")
    discovered: list[BLEDevice] = []

    try:
      raw_devices = await BleakScanner.discover(
        timeout=duration,
        return_adv=True,
      )
    except Exception as exc:
      raise RuntimeError(
        f"BLE scan failed — is Bluetooth enabled? ({exc})"
      ) from exc

    for bleak_device, adv_data in raw_devices.values():
      rssi = adv_data.rssi if adv_data.rssi is not None else -100
      if rssi < min_rssi:
        continue

      device = self._upsert_device(bleak_device, adv_data)
      discovered.append(device)

    logger.info(f"Scan complete: {len(discovered)} devices found")
    return discovered

  def _upsert_device(
    self,
    bleak_device: BleakDevice,
    adv_data: AdvertisementData,
  ) -> BLEDevice:
    """Insert or update a device in the internal registry.

    Args:
      bleak_device: Raw bleak device object.
      adv_data: Advertisement data from the scan.

    Returns:
      The BLEDevice (new or updated).
    """
    address = bleak_device.address
    rssi = adv_data.rssi if adv_data.rssi is not None else -100
    name = adv_data.local_name or bleak_device.name
    service_uuids = list(adv_data.service_uuids or [])
    manufacturer_data = dict(adv_data.manufacturer_data) if adv_data.manufacturer_data else None

    if address in self.devices:
      existing = self.devices[address]
      existing.update_seen(rssi)
      # Merge any newly discovered service UUIDs
      for uid in service_uuids:
        if uid not in existing.service_uuids:
          existing.service_uuids.append(uid)
      if name and not existing.name:
        existing.name = name
      if manufacturer_data:
        existing.manufacturer_data = manufacturer_data
      existing.category = _classify_device(
        existing.name, existing.service_uuids, existing.manufacturer_data,
      )
      return existing

    device = BLEDevice(
      address=address,
      name=name,
      rssi=rssi,
      manufacturer_data=manufacturer_data,
      service_uuids=service_uuids,
      rssi_history=[rssi],
      category=_classify_device(name, service_uuids, manufacturer_data),
    )
    self.devices[address] = device
    return device

  def get_device(self, address: str) -> BLEDevice | None:
    """Look up a device by address.

    Args:
      address: Device address (MAC or macOS UUID).

    Returns:
      BLEDevice if found, else None.
    """
    return self.devices.get(address)

  def list_devices(
    self,
    category_filter: DeviceCategory | None = None,
    threat_level_filter: str | None = None,
    sort_by: str = "rssi",
  ) -> list[BLEDevice]:
    """Return all tracked devices with optional filtering and sorting.

    Args:
      category_filter: If set, only return devices of this category.
      threat_level_filter: If set, only return devices at this threat level.
      sort_by: Sort key — one of 'rssi', 'threat_score', 'name'.

    Returns:
      Filtered and sorted list of BLEDevice.
    """
    result = list(self.devices.values())

    if category_filter is not None:
      result = [d for d in result if d.category == category_filter]

    if threat_level_filter is not None:
      result = [d for d in result if d.threat_level.value == threat_level_filter]

    sort_keys = {
      "rssi": lambda d: d.rssi,
      "threat_score": lambda d: -d.threat_score,
      "name": lambda d: (d.name or "").lower(),
    }
    key_fn = sort_keys.get(sort_by, sort_keys["rssi"])
    result.sort(key=key_fn, reverse=(sort_by == "rssi"))

    return result

  async def interrogate(
    self,
    address: str,
    timeout: float = 10.0,
  ) -> list[GATTService]:
    """Connect to a device and enumerate GATT services.

    Args:
      address: Device address.
      timeout: Connection timeout in seconds.

    Returns:
      List of GATTService with their characteristics.

    Raises:
      RuntimeError: If connection or enumeration fails.
    """
    logger.info(f"Interrogating device {address}")
    services: list[GATTService] = []

    try:
      async with BleakClient(address, timeout=timeout) as client:
        if not client.is_connected:
          raise RuntimeError(f"Failed to connect to {address}")

        for svc in client.services:
          short_uuid = svc.uuid[4:8].lower() if len(svc.uuid) >= 8 else svc.uuid
          description = GATT_SERVICE_NAMES.get(short_uuid, svc.description or "")

          characteristics: list[GATTCharacteristic] = []
          for char in svc.characteristics:
            characteristics.append(
              GATTCharacteristic(
                uuid=char.uuid,
                handle=char.handle,
                properties=char.properties,
                description=char.description or "",
              )
            )

          services.append(
            GATTService(
              uuid=svc.uuid,
              description=description,
              characteristics=characteristics,
            )
          )
    except Exception as exc:
      raise RuntimeError(
        f"GATT interrogation failed for {address}: {exc}"
      ) from exc

    # Store services on the device if we have it
    device = self.devices.get(address)
    if device:
      device.gatt_services = services

    logger.info(f"Interrogation complete: {len(services)} services on {address}")
    return services

  async def start_monitoring(
    self,
    interval: float = 15.0,
    min_rssi: int = -90,
    on_alert: Callable | None = None,
  ) -> None:
    """Start continuous background BLE monitoring.

    Args:
      interval: Seconds between scan cycles.
      min_rssi: Minimum RSSI filter.
      on_alert: Optional callback invoked with new ThreatAlert objects.
    """
    if self.is_monitoring:
      logger.warning("Monitoring already active")
      return

    self.is_monitoring = True
    self._alert_callback = on_alert
    self._monitor_task = asyncio.create_task(
      self._monitor_loop(interval, min_rssi)
    )
    logger.info("Background monitoring started")

  async def _monitor_loop(self, interval: float, min_rssi: int) -> None:
    """Internal monitoring loop that runs until stopped.

    Args:
      interval: Seconds between scan cycles.
      min_rssi: Minimum RSSI filter.
    """
    while self.is_monitoring:
      try:
        await self.scan(duration=interval * 0.8, min_rssi=min_rssi)
      except Exception as exc:
        logger.error(f"Monitor scan error: {exc}")
      await asyncio.sleep(interval * 0.2)

  async def stop_monitoring(self) -> None:
    """Stop the background monitoring loop."""
    if not self.is_monitoring:
      return

    self.is_monitoring = False
    if self._monitor_task and not self._monitor_task.done():
      self._monitor_task.cancel()
      try:
        await self._monitor_task
      except asyncio.CancelledError:
        pass
    self._monitor_task = None
    logger.info("Background monitoring stopped")

  @staticmethod
  def platform_info() -> str:
    """Return a short description of the BLE backend in use.

    Returns:
      Human-readable string describing the platform BLE backend.
    """
    system = platform.system()
    if system == "Darwin":
      return "macOS (CoreBluetooth) — device addresses are UUIDs, not MACs"
    if system == "Linux":
      return "Linux (BlueZ) — device addresses are MAC addresses"
    if system == "Windows":
      return "Windows (WinRT) — device addresses are MAC addresses"
    return f"{system} — unknown BLE backend"
