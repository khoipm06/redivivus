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

    def test_active_flag_is_set_before_the_loader_is_written(self):
        """parted marks the Windows partition active; the written loader must chainload it."""
        import struct

        from redivivus.engine import RecoveryEngine
        from redivivus.nvram import NvramManager

        class _StubBcd(BcdManager):
            def deploy_bcd(self, target_path=None, **kwargs):
                Path(target_path).write_bytes(b"regf" + b"\x00" * 64 + BcdManager.BOOTMGR_GUID.encode("utf-16le") + b"\x00" * 4096)
                return True

        def sector_with_foreign_active_partition():
            # Entry 1 (Linux-like, active) and entry 2 (NTFS Windows, inactive), blank code.
            sector = bytearray(b"\x00" * 0x1B8)
            sector += b"\x34\x12\x87\x56" + b"\x00\x00"
            e1 = bytearray(16); e1[0] = 0x80; e1[4] = 0x83
            e2 = bytearray(16); e2[0] = 0x00; e2[4] = 0x07
            struct.pack_into("<I", e1, 8, 2048); struct.pack_into("<I", e1, 12, 2048)
            struct.pack_into("<I", e2, 8, 4096); struct.pack_into("<I", e2, 12, 2048)
            sector += e1 + e2 + b"\x00" * 32
            sector += b"\x55\xaa"
            return bytes(sector)

        def fake_parted(cmd):
            # parted -s <disk> set <N> boot on: only the Nth entry keeps the active flag
            part_num = int(cmd[cmd.index("boot") - 1])
            data = bytearray(disk_img.read_bytes())
            for i in range(4):
                entry = 0x1BE + i * 16
                data[entry] = 0x80 if i == part_num - 1 else 0x00
            disk_img.write_bytes(bytes(data))
            return 0, "", ""

        with tempfile.TemporaryDirectory() as tmp:
            win_root = Path(tmp) / "win"
            (win_root / "Windows" / "Boot" / "PCAT").mkdir(parents=True)
            (win_root / "Windows" / "Boot" / "PCAT" / "bootmgr").write_bytes(b"BOOTMGR" * 300)

            disk_img = Path(tmp) / "disk.img"
            disk_img.write_bytes(sector_with_foreign_active_partition())

            part = PartitionInfo(
                device=str(disk_img) + "p2", disk=str(disk_img), part_num=2, fstype="ntfs",
                pttype="dos", is_boot_flag=False, role=PartitionRole.WINDOWS_OS,
                mount_point=str(win_root), is_mounted=True,
            )
            win = WindowsInstallation(partition=part, product_name="Windows 11")

            engine = RecoveryEngine(
                bcd_manager=_StubBcd(),
                nvram_manager=NvramManager(run_cmd_fn=lambda cmd: (0, "", "")),
            )
            engine.deployer._run_cmd = fake_parted

            plan = engine.build_plan(windows=win, esp=None, boot_mode=BootMode.BIOS)
            result = engine.execute_recovery(plan, win_root=win_root, esp_root=None)

            self.assertTrue(result.success, result.errors)
            written = disk_img.read_bytes()
            self.assertTrue(written.startswith(MBR_CODE))
            self.assertEqual(written[0x1BE], 0x00, "the foreign active entry was cleared")
            self.assertEqual(written[0x1BE + 16], 0x80, "the Windows partition is now the active one")
            self.assertTrue(any("active boot flag" in m for m in result.messages))

    def test_flag_failure_aborts_before_writing_the_loader(self):
        """If parted cannot take the flag, nothing is written: the loader would boot the wrong partition."""
        import struct

        from redivivus.engine import RecoveryEngine
        from redivivus.nvram import NvramManager

        class _StubBcd(BcdManager):
            def deploy_bcd(self, target_path=None, **kwargs):
                Path(target_path).write_bytes(b"regf" + b"\x00" * 64 + BcdManager.BOOTMGR_GUID.encode("utf-16le") + b"\x00" * 4096)
                return True

        def sector_with_foreign_active_partition():
            # Entry 1 (Linux-like) is active, entry 2 (Windows NTFS) is not; blank boot code.
            sector = bytearray(b"\x00" * 0x1B8)
            sector += b"\x34\x12\x87\x56" + b"\x00\x00"
            e1 = bytearray(16); e1[0] = 0x80; e1[4] = 0x83
            e2 = bytearray(16); e2[0] = 0x00; e2[4] = 0x07
            struct.pack_into("<I", e1, 8, 2048); struct.pack_into("<I", e1, 12, 2048)
            struct.pack_into("<I", e2, 8, 4096); struct.pack_into("<I", e2, 12, 2048)
            sector += e1 + e2 + b"\x00" * 32
            sector += b"\x55\xaa"
            return bytes(sector)

        with tempfile.TemporaryDirectory() as tmp:
            win_root = Path(tmp) / "win"
            (win_root / "Windows" / "Boot" / "PCAT").mkdir(parents=True)
            (win_root / "Windows" / "Boot" / "PCAT" / "bootmgr").write_bytes(b"BOOTMGR" * 300)

            disk_img = Path(tmp) / "disk.img"
            original = sector_with_foreign_active_partition()
            disk_img.write_bytes(original)

            part = PartitionInfo(
                device=str(disk_img) + "p2", disk=str(disk_img), part_num=2, fstype="ntfs",
                pttype="dos", is_boot_flag=False, role=PartitionRole.WINDOWS_OS,
                mount_point=str(win_root), is_mounted=True,
            )
            win = WindowsInstallation(partition=part, product_name="Windows 11")

            engine = RecoveryEngine(
                bcd_manager=_StubBcd(),
                nvram_manager=NvramManager(run_cmd_fn=lambda cmd: (0, "", "")),
            )
            engine.deployer._run_cmd = lambda cmd: (1, "", "no such partition")
            engine.mbr = MbrRepairer(backup_dir=str(Path(tmp) / "backups"))

            plan = engine.build_plan(windows=win, esp=None, boot_mode=BootMode.BIOS)
            result = engine.execute_recovery(plan, win_root=win_root, esp_root=None)

            self.assertFalse(result.success)
            self.assertEqual(disk_img.read_bytes(), original)
            self.assertFalse((win_root / "bootmgr").exists())
            self.assertTrue(any("active boot flag" in e for e in result.errors))

    def test_foreign_boot_chain_keeps_its_active_flag(self):
        """A working third-party loader keeps the flag; the tool must not hijack it."""
        import struct

        from redivivus.engine import RecoveryEngine
        from redivivus.nvram import NvramManager

        class _StubBcd(BcdManager):
            def deploy_bcd(self, target_path=None, **kwargs):
                Path(target_path).write_bytes(b"regf" + b"\x00" * 64 + BcdManager.BOOTMGR_GUID.encode("utf-16le") + b"\x00" * 4096)
                return True

        def grub_like_sector():
            # Foreign boot code with a valid signature; entry 1 (Linux) active, Windows entry 2.
            sector = bytearray(b"\xEB\x63\x90GRUB " + b"\x00" * (0x1B8 - 8))
            sector += b"\x34\x12\x87\x56" + b"\x00\x00"
            e1 = bytearray(16); e1[0] = 0x80; e1[4] = 0x83
            e2 = bytearray(16); e2[0] = 0x00; e2[4] = 0x07
            struct.pack_into("<I", e1, 8, 2048); struct.pack_into("<I", e1, 12, 2048)
            struct.pack_into("<I", e2, 8, 4096); struct.pack_into("<I", e2, 12, 2048)
            sector += e1 + e2 + b"\x00" * 32
            sector += b"\x55\xaa"
            return bytes(sector)

        parted_calls = []

        def fake_parted(cmd):
            parted_calls.append(list(cmd))
            return 0, "", ""

        with tempfile.TemporaryDirectory() as tmp:
            win_root = Path(tmp) / "win"
            (win_root / "Windows" / "Boot" / "PCAT").mkdir(parents=True)
            (win_root / "Windows" / "Boot" / "PCAT" / "bootmgr").write_bytes(b"BOOTMGR" * 300)

            disk_img = Path(tmp) / "disk.img"
            original = grub_like_sector()
            disk_img.write_bytes(original)

            part = PartitionInfo(
                device=str(disk_img) + "p2", disk=str(disk_img), part_num=2, fstype="ntfs",
                pttype="dos", is_boot_flag=False, role=PartitionRole.WINDOWS_OS,
                mount_point=str(win_root), is_mounted=True,
            )
            win = WindowsInstallation(partition=part, product_name="Windows 11")

            engine = RecoveryEngine(
                bcd_manager=_StubBcd(),
                nvram_manager=NvramManager(run_cmd_fn=lambda cmd: (0, "", "")),
            )
            engine.deployer._run_cmd = fake_parted

            plan = engine.build_plan(windows=win, esp=None, boot_mode=BootMode.BIOS)
            result = engine.execute_recovery(plan, win_root=win_root, esp_root=None)

            self.assertTrue(result.success, result.errors)
            self.assertEqual([], parted_calls, "the active flag of a working third-party chain must not be moved")
            self.assertEqual(disk_img.read_bytes()[:0x1B8], original[:0x1B8], "foreign MBR code untouched")

    def test_our_loader_with_wrong_active_partition_gets_the_flag_moved(self):
        """Our loader can only boot Windows if the Windows partition is active."""
        import struct

        from redivivus.engine import RecoveryEngine
        from redivivus.nvram import NvramManager
        from redivivus.mbr import build_mbr_sector

        class _StubBcd(BcdManager):
            def deploy_bcd(self, target_path=None, **kwargs):
                Path(target_path).write_bytes(b"regf" + b"\x00" * 64 + BcdManager.BOOTMGR_GUID.encode("utf-16le") + b"\x00" * 4096)
                return True

        def ours_but_linux_active():
            # Redivivus code already installed; entry 1 (Linux) active, Windows entry 2.
            base = bytearray(build_mbr_sector(_sample_sector()))
            base[0x1BE] = 0x80        # entry 1 active
            base[0x1BE + 16] = 0x00   # entry 2 (Windows) not active
            return bytes(base)

        def fake_parted(cmd):
            part_num = int(cmd[cmd.index("boot") - 1])
            data = bytearray(disk_img.read_bytes())
            for i in range(4):
                entry = 0x1BE + i * 16
                data[entry] = 0x80 if i == part_num - 1 else 0x00
            disk_img.write_bytes(bytes(data))
            return 0, "", ""

        with tempfile.TemporaryDirectory() as tmp:
            win_root = Path(tmp) / "win"
            (win_root / "Windows" / "Boot" / "PCAT").mkdir(parents=True)
            (win_root / "Windows" / "Boot" / "PCAT" / "bootmgr").write_bytes(b"BOOTMGR" * 300)

            disk_img = Path(tmp) / "disk.img"
            disk_img.write_bytes(ours_but_linux_active())

            part = PartitionInfo(
                device=str(disk_img) + "p2", disk=str(disk_img), part_num=2, fstype="ntfs",
                pttype="dos", is_boot_flag=False, role=PartitionRole.WINDOWS_OS,
                mount_point=str(win_root), is_mounted=True,
            )
            win = WindowsInstallation(partition=part, product_name="Windows 11")

            engine = RecoveryEngine(
                bcd_manager=_StubBcd(),
                nvram_manager=NvramManager(run_cmd_fn=lambda cmd: (0, "", "")),
            )
            engine.deployer._run_cmd = fake_parted

            plan = engine.build_plan(windows=win, esp=None, boot_mode=BootMode.BIOS)
            result = engine.execute_recovery(plan, win_root=win_root, esp_root=None)

            self.assertTrue(result.success, result.errors)
            written = disk_img.read_bytes()
            self.assertEqual(written[0x1BE + 16], 0x80, "the Windows partition is now the active one")
            self.assertTrue(any("active boot flag" in m for m in result.messages))

    def test_force_boot_flag_moves_it_even_from_a_foreign_chain(self):
        import struct

        from redivivus.engine import RecoveryEngine
        from redivivus.nvram import NvramManager
        from redivivus.mbr import build_mbr_sector

        class _StubBcd(BcdManager):
            def deploy_bcd(self, target_path=None, **kwargs):
                Path(target_path).write_bytes(b"regf" + b"\x00" * 64 + BcdManager.BOOTMGR_GUID.encode("utf-16le") + b"\x00" * 4096)
                return True

        def fake_parted(cmd):
            part_num = int(cmd[cmd.index("boot") - 1])
            data = bytearray(disk_img.read_bytes())
            for i in range(4):
                entry = 0x1BE + i * 16
                data[entry] = 0x80 if i == part_num - 1 else 0x00
            disk_img.write_bytes(bytes(data))
            return 0, "", ""

        with tempfile.TemporaryDirectory() as tmp:
            win_root = Path(tmp) / "win"
            (win_root / "Windows" / "Boot" / "PCAT").mkdir(parents=True)
            (win_root / "Windows" / "Boot" / "PCAT" / "bootmgr").write_bytes(b"BOOTMGR" * 300)

            disk_img = Path(tmp) / "disk.img"
            disk_img.write_bytes(build_mbr_sector(_sample_sector()))  # entry 1 active, ours

            part = PartitionInfo(
                device=str(disk_img) + "p2", disk=str(disk_img), part_num=2, fstype="ntfs",
                pttype="dos", is_boot_flag=False, role=PartitionRole.WINDOWS_OS,
                mount_point=str(win_root), is_mounted=True,
            )
            win = WindowsInstallation(partition=part, product_name="Windows 11")

            engine = RecoveryEngine(
                bcd_manager=_StubBcd(),
                nvram_manager=NvramManager(run_cmd_fn=lambda cmd: (0, "", "")),
            )
            engine.deployer._run_cmd = fake_parted

            plan = engine.build_plan(windows=win, esp=None, boot_mode=BootMode.BIOS, force_boot_flag=True)
            result = engine.execute_recovery(plan, win_root=win_root, esp_root=None)

            self.assertTrue(result.success, result.errors)
            self.assertEqual(disk_img.read_bytes()[0x1BE + 16], 0x80)
            self.assertEqual(disk_img.read_bytes()[0x1BE], 0x00)

    def test_legacy_recovery_backs_up_boot_files_before_writing(self):
        """The legacy path must back up the Boot directory and bootmgr, and abort when it cannot."""
        from redivivus.engine import RecoveryEngine
        from redivivus.nvram import NvramManager

        class _StubBcd(BcdManager):
            def deploy_bcd(self, target_path=None, **kwargs):
                Path(target_path).write_bytes(b"regf" + b"\x00" * 64 + BcdManager.BOOTMGR_GUID.encode("utf-16le") + b"\x00" * 4096)
                return True

        def build_case(tmp):
            win_root = Path(tmp) / "win"
            (win_root / "Boot").mkdir(parents=True)
            (win_root / "Boot" / "BCD").write_bytes(b"OLD-BCD")
            (win_root / "bootmgr").write_bytes(b"OLD-BOOTMGR")
            (win_root / "Windows" / "Boot" / "PCAT").mkdir(parents=True)
            (win_root / "Windows" / "Boot" / "PCAT" / "bootmgr").write_bytes(b"BOOTMGR" * 300)

            disk_img = Path(tmp) / "disk.img"
            disk_img.write_bytes(_sample_sector())  # blank code, Windows entry active

            part = PartitionInfo(
                device=str(disk_img) + "p1", disk=str(disk_img), part_num=1, fstype="ntfs",
                pttype="dos", is_boot_flag=True, role=PartitionRole.WINDOWS_OS,
                mount_point=str(win_root), is_mounted=True,
            )
            win = WindowsInstallation(partition=part, product_name="Windows 11")
            engine = RecoveryEngine(
                bcd_manager=_StubBcd(),
                nvram_manager=NvramManager(run_cmd_fn=lambda cmd: (0, "", "")),
            )
            return win_root, disk_img, win, engine

        with tempfile.TemporaryDirectory() as tmp:
            win_root, disk_img, win, engine = build_case(tmp)
            plan = engine.build_plan(windows=win, esp=None, boot_mode=BootMode.BIOS, backup_dir=str(Path(tmp) / "backups"))
            result = engine.execute_recovery(plan, win_root=win_root, esp_root=None)

            self.assertTrue(result.success, result.errors)
            backups = list((Path(tmp) / "backups").glob("Boot_backup_*"))
            self.assertEqual(1, len(backups), "the legacy boot chain was backed up")
            self.assertEqual(b"OLD-BCD", (backups[0] / "BCD").read_bytes())
            self.assertEqual(b"OLD-BOOTMGR", (backups[0] / "bootmgr").read_bytes())

        with tempfile.TemporaryDirectory() as tmp:
            # An unwritable backup directory must abort before anything is written.
            win_root, disk_img, win, engine = build_case(tmp)
            before = disk_img.read_bytes()
            plan = engine.build_plan(windows=win, esp=None, boot_mode=BootMode.BIOS, backup_dir="/proc/redivivus-cannot-exist")
            result = engine.execute_recovery(plan, win_root=win_root, esp_root=None)

            self.assertFalse(result.success)
            self.assertTrue(any("abort" in e.lower() for e in result.errors), result.errors)
            self.assertEqual(b"OLD-BOOTMGR", (win_root / "bootmgr").read_bytes())
            self.assertEqual(before, disk_img.read_bytes())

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


