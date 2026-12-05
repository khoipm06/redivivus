"""Tests for BCD preservation: an existing hive that already works is not rebuilt."""

import tempfile
import unittest
import uuid
from pathlib import Path

from redivivus.bcd import BcdManager
from redivivus.engine import RecoveryEngine
from redivivus.models import (
    BootMode,
    PartitionInfo,
    PartitionRole,
    WindowsInstallation,
)


def _hive_with_guid(guid: str) -> bytes:
    """A blob that passes inspect_bcd and contains the given GUID in little-endian form."""
    needle = uuid.UUID(guid.strip("{}")).bytes_le
    return b"regf" + b"\x00" * 64 + BcdManager.BOOTMGR_GUID.encode("utf-16le") + needle + b"\x00" * 4096


class _RecordingBcd(BcdManager):
    """Records deploy calls instead of touching a real hive."""

    def __init__(self):
        super().__init__()
        self.deployed = []

    def deploy_bcd(self, target_path=None, **kwargs):
        self.deployed.append(Path(target_path))
        Path(target_path).write_bytes(b"regf" + b"\x00" * 64 + BcdManager.BOOTMGR_GUID.encode("utf-16le") + b"\x00" * 4096)
        return True


class TestBcdPreservation(unittest.TestCase):
    def _windows(self, part_uuid=None):
        part = PartitionInfo(
            device="/dev/sda2", disk="/dev/sda", part_num=2, fstype="ntfs", pttype="gpt",
            role=PartitionRole.WINDOWS_OS, part_uuid=part_uuid,
        )
        return WindowsInstallation(partition=part, product_name="Windows 11")

    def test_valid_bcd_for_this_install_is_kept(self):
        win_uuid = "12345678-1234-5678-1234-567812345678"
        with tempfile.TemporaryDirectory() as tmp:
            bcd_path = Path(tmp) / "BCD"
            bcd_path.write_bytes(_hive_with_guid(win_uuid))

            bcd = _RecordingBcd()
            engine = RecoveryEngine(bcd_manager=bcd)
            win = self._windows(part_uuid=win_uuid)

            plan = engine.build_plan(windows=win, esp=None, boot_mode=BootMode.BIOS)
            plan.rebuild_bcd = False
            reason = engine._reusable_bcd_reason(bcd_path, win.partition, None)
            self.assertIsNotNone(reason)
            self.assertEqual([], bcd.deployed)

    def test_bcd_pointing_at_another_install_is_rebuilt(self):
        win_uuid = "12345678-1234-5678-1234-567812345678"
        other_uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        with tempfile.TemporaryDirectory() as tmp:
            bcd_path = Path(tmp) / "BCD"
            bcd_path.write_bytes(_hive_with_guid(other_uuid))

            engine = RecoveryEngine(bcd_manager=_RecordingBcd())
            win = self._windows(part_uuid=win_uuid)

            self.assertIsNone(engine._reusable_bcd_reason(bcd_path, win.partition, None))

    def test_invalid_bcd_is_rebuilt(self):
        with tempfile.TemporaryDirectory() as tmp:
            bcd_path = Path(tmp) / "BCD"
            bcd_path.write_bytes(b"not a hive")

            engine = RecoveryEngine(bcd_manager=_RecordingBcd())
            win = self._windows(part_uuid="12345678-1234-5678-1234-567812345678")

            self.assertIsNone(engine._reusable_bcd_reason(bcd_path, win.partition, None))

    def test_uefi_recovery_keeps_a_working_hive(self):
        """The end-to-end path must not call deploy_bcd when the hive is reusable."""
        win_uuid = "12345678-1234-5678-1234-567812345678"
        esp_uuid = "99999999-8888-7777-6666-555555555555"
        with tempfile.TemporaryDirectory() as tmp:
            esp_root = Path(tmp) / "esp"
            boot_dir = esp_root / "EFI" / "Microsoft" / "Boot"
            boot_dir.mkdir(parents=True)
            bcd_path = boot_dir / "BCD"
            bcd_path.write_bytes(_hive_with_guid(win_uuid) + uuid.UUID(esp_uuid.strip("{}")).bytes_le)

            bcd = _RecordingBcd()
            engine = RecoveryEngine(bcd_manager=bcd)

            esp = PartitionInfo(
                device="/dev/sda1", disk="/dev/sda", part_num=1, fstype="vfat", pttype="gpt",
                role=PartitionRole.ESP, is_esp=True, part_uuid=esp_uuid, mount_point=str(esp_root),
            )
            win = self._windows(part_uuid=win_uuid)
            win.partition.mount_point = str(Path(tmp) / "win")

            plan = engine.build_plan(windows=win, esp=esp, boot_mode=BootMode.UEFI, update_nvram=False)
            result = engine.execute_recovery(plan, win_root=Path(tmp) / "win", esp_root=esp_root)

            self.assertEqual([], bcd.deployed, "a usable hive must not be regenerated")
            self.assertTrue(any("retained" in m for m in result.messages), result.messages)

    def test_rebuild_bcd_forces_regeneration(self):
        win_uuid = "12345678-1234-5678-1234-567812345678"
        with tempfile.TemporaryDirectory() as tmp:
            bcd_path = Path(tmp) / "BCD"
            bcd_path.write_bytes(_hive_with_guid(win_uuid))

            bcd = _RecordingBcd()
            engine = RecoveryEngine(bcd_manager=bcd)
            win = self._windows(part_uuid=win_uuid)

            plan = engine.build_plan(windows=win, esp=None, boot_mode=BootMode.BIOS, rebuild_bcd=True)
            self.assertTrue(plan.rebuild_bcd)


if __name__ == "__main__":
    unittest.main()
