"""
Regression tests for failure-path hardening.

Each test pins behavior that previously failed silently: BCD configuration errors,
ESP detection gaps, stale NVRAM entries, backup handling, and deploy-time checks.
"""

import os
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from redivivus import bcd as bcd_module
from redivivus.bcd import BcdManager
from redivivus.deployer import BootDeployer
from redivivus.engine import RecoveryEngine
from redivivus.models import (
    BootMode,
    PartitionInfo,
    PartitionRole,
    WindowsInstallation,
)
from redivivus.nvram import NvramManager
from redivivus.scanner import SystemScanner


def _minimal_pe() -> bytes:
    image = bytearray(512)
    image[0:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, 0x80)
    image[0x80:0x84] = b"PE\x00\x00"
    return bytes(image)


def _setup_mock_windows(root: Path, with_bootmgfw: bool = True) -> None:
    efi = root / "Windows" / "Boot" / "EFI"
    pcat = root / "Windows" / "Boot" / "PCAT"
    cfg = root / "Windows" / "System32" / "config"
    efi.mkdir(parents=True)
    pcat.mkdir(parents=True)
    cfg.mkdir(parents=True)
    if with_bootmgfw:
        (efi / "bootmgfw.efi").write_bytes(_minimal_pe())
    (efi / "bootmgr.efi").write_bytes(_minimal_pe())
    (efi / "boot.sdi").write_bytes(b"SDI")
    (pcat / "bootmgr").write_bytes(b"BOOTMGR")


def _gpt_part(device, num, uuid, disk_guid="33333333-3333-3333-3333-333333333333"):
    return PartitionInfo(
        device=device,
        disk=device.rstrip("0123456789").rstrip("p") if "nvme" in device else "/dev/sda",
        part_num=num,
        fstype="ntfs",
        part_uuid=uuid,
        disk_guid=disk_guid,
        pttype="gpt",
        role=PartitionRole.WINDOWS_OS,
    )


class TestBcdFailurePropagation(unittest.TestCase):
    def test_deploy_bcd_fails_when_hivexsh_fails(self):
        mgr = BcdManager(run_cmd_fn=lambda *a, **k: (1, "", "simulated hivex failure"))
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "BCD"
            result = mgr.deploy_bcd(target, boot_mode=BootMode.UEFI)
            self.assertFalse(result)
            self.assertTrue(mgr.last_error)

    def test_binary_patch_rejects_template_with_unexpected_placeholder_count(self):
        mgr = BcdManager()
        with tempfile.TemporaryDirectory() as tmp:
            # A valid regf hive with no placeholders: patch must fail, not claim success
            target = Path(tmp) / "BCD"
            target.write_bytes(b"regf" + b"\x00" * 8192)
            ok = mgr._patch_uefi_template_binary(
                target,
                windows_partition=_gpt_part("/dev/sda2", 2, "22222222-2222-2222-2222-222222222222"),
                esp_partition=_gpt_part("/dev/sda1", 1, "11111111-1111-1111-1111-111111111111"),
            )
            self.assertFalse(ok)

    def test_binary_patch_requires_gpt_guids(self):
        mgr = BcdManager()
        from redivivus.templates.bcd_data import get_uefi_bcd_template

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "BCD"
            target.write_bytes(get_uefi_bcd_template())
            ok = mgr._patch_uefi_template_binary(
                target,
                windows_partition=PartitionInfo(device="/dev/sda2", disk="/dev/sda", part_num=2, fstype="ntfs"),
                esp_partition=PartitionInfo(device="/dev/sda1", disk="/dev/sda", part_num=1, fstype="vfat"),
            )
            self.assertFalse(ok)

    def test_bios_bcd_without_hivexsh_fails_loudly(self):
        mgr = BcdManager()
        with patch.object(bcd_module.shutil, "which", return_value=None):
            with tempfile.TemporaryDirectory() as tmp:
                target = Path(tmp) / "BCD"
                ok = mgr.deploy_bcd(target, boot_mode=BootMode.BIOS)
                self.assertFalse(ok)
                self.assertIn("hivex", mgr.last_error.lower())


class TestEspDetection(unittest.TestCase):
    def test_gpt_type_guid_detects_esp_without_label_or_flags(self):
        self.assertTrue(
            SystemScanner._check_is_esp(
                "vfat", "", "0x8000000000000000", None, None,
                "c12a7328-f81f-11d2-ba4b-00a0c93ec93b",
            )
        )

    def test_gpt_type_guid_uppercase_detects_esp(self):
        self.assertTrue(
            SystemScanner._check_is_esp(
                "vfat", "", "", None, None, "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
            )
        )

    def test_non_esp_gpt_type_not_detected(self):
        self.assertFalse(
            SystemScanner._check_is_esp(
                "vfat", "", "", None, None, "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"
            )
        )


class TestNvramGuidMatching(unittest.TestCase):
    SAMPLE = (
        "BootCurrent: 0001\n"
        "BootOrder: 0001,0000\n"
        "Boot0000* Windows Boot Manager\tHD(1,GPT,0000003f-3190-8b95-203c-db017e000000,0x800,0x89800)/File(\\EFI\\Microsoft\\Boot\\bootmgfw.efi)\n"
        "Boot0001* Linux\tHD(2,GPT,11111111-2222-3333-4444-555555555555,0x800,0x89800)/File(\\EFI\\linux\\shimx64.efi)\n"
    )

    def test_parse_captures_partition_guid(self):
        entries, order = SystemScanner.parse_efibootmgr_output(self.SAMPLE)
        win = next(e for e in entries if e.boot_num == "0000")
        self.assertEqual(win.partition_guid, "0000003f-3190-8b95-203c-db017e000000")
        self.assertEqual(order, ["0001", "0000"])

    def test_stale_windows_entry_for_other_disk_is_not_reused(self):
        cmds = []

        def mock_cmd(cmd):
            cmds.append(list(cmd))
            if cmd[:1] == ["efibootmgr"] and "-v" in cmd:
                return 0, self.SAMPLE, ""
            if cmd[:2] == ["efibootmgr", "-c"]:
                created = (
                    "BootOrder: 0001,\n"
                    "Boot0000* Windows Boot Manager\tHD(1,GPT,0000003f-3190-8b95-203c-db017e000000,0x800,0x89800)/File(\\EFI\\Microsoft\\Boot\\bootmgfw.efi)\n"
                    "Boot0001* Linux\tHD(2,GPT,11111111-2222-3333-4444-555555555555,0x800,0x89800)/File(\\EFI\\linux\\shimx64.efi)\n"
                    "Boot0002* Windows Boot Manager\tHD(3,GPT,99999999-8888-8777-6666-555555555555,0x800,0x89800)/File(\\EFI\\Microsoft\\Boot\\bootmgfw.efi)\n"
                )
                return 0, created, ""
            return 0, "", ""

        mgr = NvramManager(run_cmd_fn=mock_cmd)
        esp = PartitionInfo(
            device="/dev/nvme0n1p1", disk="/dev/nvme0n1", part_num=1,
            fstype="vfat", role=PartitionRole.ESP,
            part_uuid="99999999-8888-8777-6666-555555555555", disk_guid="33333333-3333-3333-3333-333333333333",
        )
        ok, actions, errors = mgr.create_or_update_windows_entry(esp, set_first=False)
        self.assertTrue(any("-c" in c for c in cmds), "expected a new entry to be created for this ESP")
        self.assertTrue(any("stale" in a.lower() for a in actions))

    def test_matching_entry_is_reused_not_duplicated(self):
        def mock_cmd(cmd):
            if cmd[:1] == ["efibootmgr"] and "-v" in cmd:
                return 0, self.SAMPLE, ""
            return 0, "", ""

        mgr = NvramManager(run_cmd_fn=mock_cmd)
        esp = PartitionInfo(
            device="/dev/nvme0n1p1", disk="/dev/nvme0n1", part_num=1,
            fstype="vfat", role=PartitionRole.ESP,
            part_uuid="0000003f-3190-8b95-203c-db017e000000",
        )
        ok, actions, errors = mgr.create_or_update_windows_entry(esp, set_first=False)
        self.assertTrue(ok)
        self.assertTrue(any("Boot0000" in a for a in actions))

    def test_failed_bootorder_update_is_reported(self):
        esp_uuid = "0000003f-3190-8b95-203c-db017e000000"

        def mock_cmd(cmd):
            if cmd[:1] == ["efibootmgr"] and "-v" in cmd:
                return 0, self.SAMPLE, ""
            if cmd[:2] == ["efibootmgr", "-o"]:
                return 1, "", "simulated efibootmgr failure"
            return 0, "", ""

        mgr = NvramManager(run_cmd_fn=mock_cmd)
        esp = PartitionInfo(
            device="/dev/sda1", disk="/dev/sda", part_num=1,
            fstype="vfat", role=PartitionRole.ESP, part_uuid=esp_uuid,
        )
        ok, actions, errors = mgr.create_or_update_windows_entry(esp, set_first=True)
        self.assertFalse(ok)
        self.assertTrue(any("boot order" in e.lower() for e in errors))


class TestDeployerHardening(unittest.TestCase):
    def test_missing_bootmgfw_is_an_error(self):
        with tempfile.TemporaryDirectory() as win, tempfile.TemporaryDirectory() as esp:
            _setup_mock_windows(Path(win), with_bootmgfw=False)
            d = BootDeployer()
            ok, actions, errors = d.deploy_uefi_boot_assets(Path(win), Path(esp))
            self.assertFalse(ok)
            self.assertTrue(any("bootmgfw.efi" in e for e in errors))

    def test_unreadable_existing_fallback_is_preserved(self):
        with tempfile.TemporaryDirectory() as win, tempfile.TemporaryDirectory() as esp:
            _setup_mock_windows(Path(win))
            fallback = Path(esp) / "EFI" / "Boot" / "bootx64.efi"
            fallback.mkdir(parents=True)  # a directory named bootx64.efi cannot be read as a file
            d = BootDeployer()
            ok, actions, errors = d.deploy_uefi_boot_assets(Path(win), Path(esp))
            self.assertTrue(fallback.is_dir(), "unreadable fallback loader must not be overwritten")
            self.assertTrue(any("Preserved" in a for a in actions))

    def test_backup_goes_outside_esp_and_is_unique(self):
        with tempfile.TemporaryDirectory() as esp_tmp, tempfile.TemporaryDirectory() as backup_tmp:
            ms_boot = Path(esp_tmp) / "EFI" / "Microsoft" / "Boot"
            ms_boot.mkdir(parents=True)
            (ms_boot / "bootmgfw.efi").write_bytes(b"x")
            d = BootDeployer()
            first = d.backup_existing_boot_dir(ms_boot.parent, backup_parent=backup_tmp)
            second = d.backup_existing_boot_dir(ms_boot.parent, backup_parent=backup_tmp)
            self.assertIsNotNone(first)
            self.assertIsNotNone(second)
            self.assertNotEqual(first, second)
            self.assertFalse(str(first).startswith(str(Path(esp_tmp))))


class TestEngineFailureModes(unittest.TestCase):
    def _engine(self):
        mock = lambda cmd: (0, "BootOrder: 0000\nBoot0000* Windows Boot Manager\n", "")
        return RecoveryEngine(nvram_manager=NvramManager(run_cmd_fn=mock))

    def _plan(self, engine, win, esp):
        return engine.build_plan(windows=win, esp=esp, boot_mode=BootMode.UEFI, update_nvram=True)

    def _win_esp(self, tmp):
        win_part = PartitionInfo(
            device="/dev/sda2", disk="/dev/sda", part_num=2, fstype="ntfs",
            part_uuid="22222222-2222-2222-2222-222222222222",
            disk_guid="33333333-3333-3333-3333-333333333333", pttype="gpt",
        )
        esp_part = PartitionInfo(
            device="/dev/sda1", disk="/dev/sda", part_num=1, fstype="vfat",
            part_uuid="11111111-1111-1111-1111-111111111111",
            disk_guid="33333333-3333-3333-3333-333333333333", pttype="gpt",
        )
        return WindowsInstallation(partition=win_part, product_name="Windows 11"), esp_part

    def test_bcd_failure_fails_recovery(self):
        with tempfile.TemporaryDirectory() as tmp_win, tempfile.TemporaryDirectory() as tmp_esp:
            win_root = Path(tmp_win)
            esp_root = Path(tmp_esp)
            _setup_mock_windows(win_root)
            engine = self._engine()
            engine.bcd = BcdManager(run_cmd_fn=lambda *a, **k: (1, "", "boom"))
            engine.bcd.last_error = "boom"
            # Partitions without GPT UUIDs: with hivexsh the injected run_cmd_fn fails
            # the hive script; without hivexsh the binary patcher refuses to fabricate
            # zeroed device elements. Both ways BCD configuration must fail loudly.
            win, esp = WindowsInstallation(
                partition=PartitionInfo(
                    device="/dev/sda2", disk="/dev/sda", part_num=2, fstype="ntfs", pttype="gpt",
                ),
                product_name="Windows 11",
            ), PartitionInfo(
                device="/dev/sda1", disk="/dev/sda", part_num=1, fstype="vfat", pttype="gpt",
            )
            result = engine.execute_recovery(self._plan(engine, win, esp), win_root=win_root, esp_root=esp_root)
            self.assertFalse(result.success)
            self.assertTrue(any("BCD" in e for e in result.errors))

    def test_backup_failure_aborts_before_writing(self):
        with tempfile.TemporaryDirectory() as tmp_win, tempfile.TemporaryDirectory() as tmp_esp:
            win_root = Path(tmp_win)
            esp_root = Path(tmp_esp)
            _setup_mock_windows(win_root)
            # Pre-existing Microsoft dir so backup is attempted
            ms_dir = esp_root / "EFI" / "Microsoft"
            ms_dir.mkdir(parents=True)
            engine = self._engine()
            with patch.object(engine.deployer, "backup_existing_boot_dir", return_value=None):
                win, esp = self._win_esp(Path(tmp_win))
                result = engine.execute_recovery(self._plan(engine, win, esp), win_root=win_root, esp_root=esp_root)
            self.assertFalse(result.success)
            self.assertTrue(any("ackup" in e for e in result.errors))
            # Nothing was deployed: our sentinel file must be untouched and no bootmgfw copied
            self.assertFalse((ms_dir / "Boot" / "bootmgfw.efi").exists())

    def test_nvram_failure_is_warning_not_fatal(self):
        with tempfile.TemporaryDirectory() as tmp_win, tempfile.TemporaryDirectory() as tmp_esp:
            win_root = Path(tmp_win)
            esp_root = Path(tmp_esp)
            _setup_mock_windows(win_root)
            eng = self._engine()
            eng.nvram = NvramManager(run_cmd_fn=lambda cmd: (1, "", "nvram exploded"))
            win, esp = self._win_esp(Path(tmp_win))
            result = eng.execute_recovery(self._plan(eng, win, esp), win_root=win_root, esp_root=esp_root)
            self.assertTrue(result.success, result.errors)
            self.assertTrue(any(m.startswith("WARNING") for m in result.messages))


if __name__ == "__main__":
    unittest.main()
