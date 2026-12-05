"""Tests for BCD preservation: an existing hive that already works is not rebuilt."""

import tempfile
import unittest
import uuid
from pathlib import Path

from redivivus import bcd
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

    def test_bcd_for_another_mbr_install_is_rebuilt(self):
        """On MBR disks the hive is matched by partition offset + disk signature, not GUID."""
        with tempfile.TemporaryDirectory() as tmp:
            bcd_path = Path(tmp) / "BCD"
            foreign_element = BcdManager.construct_partition_device_element(
                partition_offset=1048576, disk_signature=0xDEADBEEF, is_gpt=False
            )
            own_element = BcdManager.construct_partition_device_element(
                partition_offset=2097152, disk_signature=0x12345678, is_gpt=False
            )
            engine = RecoveryEngine(bcd_manager=_RecordingBcd())
            target = PartitionInfo(
                device="/dev/sda3", disk="/dev/sda", part_num=3, fstype="ntfs", pttype="dos",
                role=PartitionRole.WINDOWS_OS, partition_offset=2097152, disk_signature=0x12345678,
            )

            bcd_path.write_bytes(
                b"regf" + b"\x00" * 64 + BcdManager.BOOTMGR_GUID.encode("utf-16le")
                + foreign_element + b"\x00" * 4096
            )
            self.assertIsNone(engine._reusable_bcd_reason(bcd_path, target, None),
                              "a hive configured for another MBR install must be rebuilt")

            # The same hive referencing this very install is kept.
            bcd_path.write_bytes(
                b"regf" + b"\x00" * 64 + BcdManager.BOOTMGR_GUID.encode("utf-16le")
                + own_element + b"\x00" * 4096
            )
            self.assertIsNotNone(engine._reusable_bcd_reason(bcd_path, target, None))

            # An unconfigured template (zeroed device elements) is not a usable hive.
            bcd_path.write_bytes(
                b"regf" + b"\x00" * 64 + BcdManager.BOOTMGR_GUID.encode("utf-16le")
                + bcd.BcdManager._device_placeholder(0x05) + b"\x00" * 4096
            )
            self.assertIsNone(engine._reusable_bcd_reason(bcd_path, target, None))

    def test_pcat_fallback_rejects_a_configured_foreign_hive(self):
        """Without hivexsh, an already-configured source hive for another install must fail loudly."""
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            foreign_element = BcdManager.construct_partition_device_element(
                partition_offset=1048576, disk_signature=0xDEADBEEF, is_gpt=False
            )
            blob = (
                b"regf" + b"\x00" * 64 + BcdManager.BOOTMGR_GUID.encode("utf-16le")
                + BcdManager.WINDOWS_LOADER_GUID.encode("utf-16le")
                + foreign_element + b"\x00" * 4096
            )
            source = Path(tmp) / "source-BCD"
            source.write_bytes(blob)
            target = Path(tmp) / "target-BCD"
            target.write_bytes(blob)

            other_install = PartitionInfo(
                device="/dev/sda2", disk="/dev/sda", part_num=2, fstype="ntfs", pttype="dos",
                role=PartitionRole.WINDOWS_OS, partition_offset=2097152, disk_signature=0x12345678,
            )
            mgr = BcdManager()
            with patch("redivivus.bcd.shutil.which", return_value=None):
                ok = mgr.deploy_bcd(
                    target_path=target, source_template=source, boot_mode=BootMode.BIOS,
                    windows_partition=other_install,
                )
            self.assertFalse(ok, "a configured hive for another install must not be adopted")
            self.assertIn("different layout", mgr.last_error or "")

            # The same hive configured for this very install is accepted as-is.
            this_install = PartitionInfo(
                device="/dev/sda2", disk="/dev/sda", part_num=2, fstype="ntfs", pttype="dos",
                role=PartitionRole.WINDOWS_OS, partition_offset=1048576, disk_signature=0xDEADBEEF,
            )
            target.write_bytes(blob)
            with patch("redivivus.bcd.shutil.which", return_value=None):
                self.assertTrue(mgr.deploy_bcd(
                    target_path=target, source_template=source, boot_mode=BootMode.BIOS,
                    windows_partition=this_install,
                ))

    def test_plan_describes_the_nvram_action_the_engine_takes(self):
        """A matched entry is revived in the plan, not advertised as a fresh create."""
        from redivivus.models import EfiBootEntry

        esp_uuid = "11111111-2222-3333-4444-555555555555"
        esp = PartitionInfo(
            device="/dev/sda1", disk="/dev/sda", part_num=1, fstype="vfat", pttype="gpt",
            role=PartitionRole.ESP, is_esp=True, part_uuid=esp_uuid,
        )
        win = WindowsInstallation(partition=self._windows().partition, product_name="Windows 11")
        engine = RecoveryEngine()

        entry = EfiBootEntry(
            boot_num="0001", label="Windows Boot Manager", active=True,
            file_path="\\EFI\\Microsoft\\Boot\\bootmgfw.efi", partition_guid=esp_uuid,
        )
        plan = engine.build_plan(
            windows=win, esp=esp, boot_mode=BootMode.UEFI, update_nvram=True,
            nvram_entries=[entry],
        )
        nvram = next(a for a in plan.actions if a.category == "NVRAM")
        self.assertIn("Reuse existing NVRAM entry Boot0001", nvram.description)
        self.assertNotIn("efibootmgr -c", nvram.command or "")

        inactive = EfiBootEntry(
            boot_num="0002", label="Windows Boot Manager", active=False,
            file_path="\\EFI\\Microsoft\\Boot\\bootmgfw.efi", partition_guid=esp_uuid,
        )
        plan = engine.build_plan(
            windows=win, esp=esp, boot_mode=BootMode.UEFI, update_nvram=True,
            nvram_entries=[inactive],
        )
        nvram = next(a for a in plan.actions if a.category == "NVRAM")
        self.assertIn("re-activate", nvram.description)
        self.assertIn("efibootmgr -a -b 0002", nvram.command)

        plan = engine.build_plan(
            windows=win, esp=esp, boot_mode=BootMode.UEFI, update_nvram=True, nvram_entries=[],
        )
        nvram = next(a for a in plan.actions if a.category == "NVRAM")
        self.assertIn("Create a new", nvram.description)
        self.assertIn("efibootmgr -c", nvram.command)

    def test_plan_shows_only_the_commands_the_engine_runs(self):
        """An active entry that is already first needs no command at all."""
        from redivivus.models import EfiBootEntry

        esp_uuid = "11111111-2222-3333-4444-555555555555"
        esp = PartitionInfo(
            device="/dev/sda1", disk="/dev/sda", part_num=1, fstype="vfat", pttype="gpt",
            role=PartitionRole.ESP, is_esp=True, part_uuid=esp_uuid,
        )
        win = WindowsInstallation(partition=self._windows().partition, product_name="Windows 11")
        engine = RecoveryEngine()

        active = EfiBootEntry(
            boot_num="0001", label="Windows Boot Manager", active=True,
            file_path="\\EFI\\Microsoft\\Boot\\bootmgfw.efi", partition_guid=esp_uuid,
        )
        plan = engine.build_plan(
            windows=win, esp=esp, boot_mode=BootMode.UEFI, nvram_entries=[active],
            current_boot_order=["0001", "0002"],
        )
        nvram = next(a for a in plan.actions if a.category == "NVRAM")
        self.assertIsNone(nvram.command)
        self.assertIn("nothing to change", nvram.description)

        # Not first in the order: only the reordering runs, never the activation.
        plan = engine.build_plan(
            windows=win, esp=esp, boot_mode=BootMode.UEFI, nvram_entries=[active],
            current_boot_order=["0002", "0001"], set_first=True,
        )
        nvram = next(a for a in plan.actions if a.category == "NVRAM")
        self.assertEqual("efibootmgr -o 0001,0002", nvram.command)
        self.assertNotIn("-a", nvram.command)

        # Inactive entry: activation runs, and the order command lists the real order.
        inactive = EfiBootEntry(
            boot_num="0002", label="Windows Boot Manager", active=False,
            file_path="\\EFI\\Microsoft\\Boot\\bootmgfw.efi", partition_guid=esp_uuid,
        )
        plan = engine.build_plan(
            windows=win, esp=esp, boot_mode=BootMode.UEFI, nvram_entries=[inactive],
            current_boot_order=["0003", "0002"], set_first=True,
        )
        nvram = next(a for a in plan.actions if a.category == "NVRAM")
        self.assertEqual(
            "efibootmgr -a -b 0002; efibootmgr -o 0002,0003", nvram.command
        )

    def test_plan_states_the_backup_destination(self):
        with tempfile.TemporaryDirectory() as tmp:
            win = self._windows()
            engine = RecoveryEngine()
            plan = engine.build_plan(windows=win, esp=None, boot_mode=BootMode.BIOS, backup_dir=tmp)
            backup = next(a for a in plan.actions if a.category == "Backup")
            self.assertIn(tmp, backup.description)

    def test_plan_mentions_the_backup_destination_on_uefi(self):
        with tempfile.TemporaryDirectory() as tmp:
            esp = PartitionInfo(
                device="/dev/sda1", disk="/dev/sda", part_num=1, fstype="vfat", pttype="gpt",
                role=PartitionRole.ESP, is_esp=True,
            )
            engine = RecoveryEngine()
            plan = engine.build_plan(windows=self._windows(), esp=esp, boot_mode=BootMode.UEFI, backup_dir=tmp)
            backup = next(a for a in plan.actions if a.category == "Backup")
            self.assertIn(tmp, backup.description)

    def test_bios_on_gpt_warns_that_the_recovery_cannot_boot(self):
        """A legacy-mode plan on a GPT disk must not imply success."""
        plan = RecoveryEngine().build_plan(windows=self._windows(), esp=None, boot_mode=BootMode.BIOS)
        warning = next(a for a in plan.actions if a.category == "Warning")
        self.assertIn("cannot make this machine boot", warning.description)
        self.assertIn("--mode UEFI", warning.description)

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
