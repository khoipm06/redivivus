"""Integration test: BIOS-mode recovery repairs a blank MBR end to end."""

import tempfile
import unittest
from pathlib import Path

from redivivus.bcd import BcdManager
from redivivus.engine import RecoveryEngine
from redivivus.models import (
    BootMode,
    PartitionInfo,
    PartitionRole,
    WindowsInstallation,
)
from redivivus.nvram import NvramManager

from redivivus.mbr import MBR_CODE, MbrRepairer


def _sample_sector():
    import struct
    sector = bytearray(b"\x00" * 0x1B8)  # blank boot code, one active NTFS partition entry
    sector += b"\x34\x12\x87\x56"   # disk signature
    sector += b"\x00\x00"           # reserved
    part = bytearray(16)
    part[0] = 0x80
    part[4] = 0x07                  # NTFS
    struct.pack_into("<I", part, 8, 2048)
    struct.pack_into("<I", part, 12, 2048)
    sector += part
    sector += b"\x00" * (0x1BE + 64 - len(sector))
    sector += b"\x55\xaa"
    assert len(sector) == 512
    return bytes(sector)



class TestMbrInBiosRecovery(unittest.TestCase):
    """End-to-end BIOS recovery rewrites the MBR of the target disk image."""

    def test_bios_recovery_repairs_blank_mbr(self):
        from redivivus.bcd import BcdManager
        from redivivus.engine import RecoveryEngine
        from redivivus.models import (
            BootMode,
            PartitionInfo,
            PartitionRole,
            WindowsInstallation,
        )
        from redivivus.nvram import NvramManager

        class _StubBcd(BcdManager):
            def deploy_bcd(self, target_path=None, **kwargs):
                # Write a minimal regf blob that passes inspect_bcd (regf + bootmgr GUID present)
                blob = b"regf" + b"\x00" * 64 + BcdManager.BOOTMGR_GUID.encode("utf-16le") + b"\x00" * 4096
                Path(target_path).write_bytes(blob)
                return True

        def mock_cmd(cmd):
            return 0, "", ""

        with tempfile.TemporaryDirectory() as tmp:
            win_root = Path(tmp) / "win"
            (win_root / "Windows" / "Boot" / "PCAT").mkdir(parents=True)
            (win_root / "Windows" / "Boot" / "PCAT" / "bootmgr").write_bytes(b"BOOTMGR" * 300)
            (win_root / "Windows" / "Boot" / "PCAT" / "boot.sdi").write_bytes(b"SDI")

            disk_img = Path(tmp) / "disk.img"
            disk_img.write_bytes(_sample_sector())  # blank boot code, one active NTFS partition entry

            part = PartitionInfo(
                device=str(disk_img) + "p1",
                disk=str(disk_img),
                part_num=1,
                fstype="ntfs",
                pttype="dos",
                is_boot_flag=False,
                role=PartitionRole.WINDOWS_OS,
                mount_point=str(win_root),
                is_mounted=True,
            )
            win = WindowsInstallation(partition=part, product_name="Windows 11")

            nvram = NvramManager(run_cmd_fn=lambda cmd: (0, "BootOrder: 0000\n", ""))
            engine = RecoveryEngine(bcd_manager=_StubBcd(), nvram_manager=nvram)
            # parted (boot flag) goes through the deployer's command runner; stub it
            engine.deployer._run_cmd = mock_cmd

            plan = engine.build_plan(windows=win, esp=None, boot_mode=BootMode.BIOS)
            result = engine.execute_recovery(plan, win_root=win_root, esp_root=None)

            self.assertTrue(result.success, result.errors)
            written = disk_img.read_bytes()
            self.assertTrue(written.startswith(MBR_CODE))
            self.assertEqual(written[0x1BE:0x1BE + 16], _sample_sector()[0x1BE:0x1BE + 16])
            self.assertTrue(any("MBR boot code" in m for m in result.messages))

    def test_mbr_repair_runs_before_boot_flag_and_aborts_on_failure(self):
        """A failing MBR step must stop recovery before parted/bootmgr/BCD are touched."""
        from redivivus.bcd import BcdManager
        from redivivus.engine import RecoveryEngine
        from redivivus.nvram import NvramManager

        class _StubBcd(BcdManager):
            def deploy_bcd(self, target_path=None, **kwargs):
                Path(target_path).write_bytes(b"regf" + b"\x00" * 64 + BcdManager.BOOTMGR_GUID.encode("utf-16le") + b"\x00" * 4096)
                return True

        ran_cmds = []

        def mock_cmd(cmd):
            ran_cmds.append(list(cmd))
            return 0, "", ""

        with tempfile.TemporaryDirectory() as tmp:
            win_root = Path(tmp) / "win"
            (win_root / "Windows" / "Boot" / "PCAT").mkdir(parents=True)
            (win_root / "Windows" / "Boot" / "PCAT" / "bootmgr").write_bytes(b"BOOTMGR" * 300)

            disk_img = Path(tmp) / "disk.img"
            disk_img.write_bytes(_sample_sector())

            part = PartitionInfo(
                device=str(disk_img) + "p1",
                disk=str(disk_img),
                part_num=1,
                fstype="ntfs",
                pttype="dos",
                is_boot_flag=False,
                role=PartitionRole.WINDOWS_OS,
                mount_point=str(win_root),
                is_mounted=True,
            )
            win = WindowsInstallation(partition=part, product_name="Windows 11")

            nvram = NvramManager(run_cmd_fn=lambda cmd: (0, "BootOrder: 0000\n", ""))
            engine = RecoveryEngine(bcd_manager=_StubBcd(), nvram_manager=nvram)
            engine.deployer._run_cmd = mock_cmd
            engine.mbr = MbrRepairer(backup_dir="/proc/redivivus-definitely-not-writable")

            plan = engine.build_plan(windows=win, esp=None, boot_mode=BootMode.BIOS)
            result = engine.execute_recovery(plan, win_root=win_root, esp_root=None)

            self.assertFalse(result.success)
            self.assertFalse((win_root / "bootmgr").exists())
            self.assertEqual([], [c for c in ran_cmds if c and c[0] == "parted"])

    def test_gpt_disk_gets_no_mbr_action(self):
        from redivivus.engine import RecoveryEngine
        from redivivus.models import BootMode

        with tempfile.TemporaryDirectory() as tmp:
            part = PartitionInfo(
                device="/dev/sda2", disk="/dev/sda", part_num=2, fstype="ntfs",
                pttype="gpt", role=PartitionRole.WINDOWS_OS,
            )
            win = WindowsInstallation(partition=part, product_name="Windows 11")
            engine = RecoveryEngine()
            plan = engine.build_plan(windows=win, esp=None, boot_mode=BootMode.BIOS)
            self.assertFalse(any(a.category == "MBR" for a in plan.actions))


