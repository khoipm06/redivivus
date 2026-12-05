import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from redivivus.models import PartitionRole
from redivivus.scanner import SystemScanner


SAMPLE_LSBLK_JSON = {
    "blockdevices": [
        {
            "name": "sda",
            "type": "disk",
            "pttype": "gpt",
            "ptuuid": "a1b2c3d4-e5f6-7a8b-9c0d-1e2f3a4b5c6d",
            "size": "500107862016",
            "children": [
                {
                    "name": "sda1",
                    "path": "/dev/sda1",
                    "type": "part",
                    "fstype": "vfat",
                    "label": "ESP",
                    "uuid": "A1B2-C3D4",
                    "partuuid": "c12a7328-f81f-11d2-ba4b-00a0c93ec93b",
                    "size": "536870912",
                    "mountpoint": "/mnt/esp",
                    "partflags": "boot,esp",
                    "start": 2048,
                },
                {
                    "name": "sda2",
                    "path": "/dev/sda2",
                    "type": "part",
                    "fstype": "ntfs",
                    "label": "Windows 11",
                    "uuid": "4E1A2B3C4D5E6F70",
                    "partuuid": "550e8400-e29b-41d4-a716-446655440000",
                    "size": "107374182400",
                    "mountpoint": "/mnt/windows",
                    "partflags": "",
                    "start": 1050624,
                },
                {
                    "name": "sda3",
                    "path": "/dev/sda3",
                    "type": "part",
                    "fstype": "ext4",
                    "label": "LinuxRoot",
                    "uuid": "fedcba98-7654-3210-fedc-ba9876543210",
                    "partuuid": "660e8400-e29b-41d4-a716-446655440000",
                    "size": "53687091200",
                    "mountpoint": "/",
                    "partflags": "",
                    "start": 210765824,
                },
            ],
        }
    ]
}

SAMPLE_NVME_LSBLK_JSON = {
    "blockdevices": [
        {
            "name": "nvme0n1",
            "type": "disk",
            "pttype": "gpt",
            "ptuuid": "b2c3d4e5-f6a7-8b9c-0d1e-2f3a4b5c6d7e",
            "size": "256060514304",
            "children": [
                {
                    "name": "nvme0n1p1",
                    "path": "/dev/nvme0n1p1",
                    "type": "part",
                    "fstype": "vfat",
                    "label": "ESP",
                    "uuid": "B2C3-D4E5",
                    "partuuid": "c12a7328-f81f-11d2-ba4b-00a0c93ec93b",
                    "size": "536870912",
                    "mountpoint": "/boot/efi",
                    "partflags": "boot,esp",
                    "start": 2048,
                },
                {
                    "name": "nvme0n1p2",
                    "path": "/dev/nvme0n1p2",
                    "type": "part",
                    "fstype": "ntfs",
                    "label": "Windows OS",
                    "uuid": "9999999999999999",
                    "partuuid": "88888888-8888-8888-8888-888888888888",
                    "size": "100000000000",
                    "mountpoint": "/mnt/win",
                    "partflags": "",
                    "start": 1050624,
                },
            ],
        }
    ]
}

SAMPLE_MBR_LSBLK_JSON = {
    "blockdevices": [
        {
            "name": "sda",
            "type": "disk",
            "pttype": "dos",
            "ptuuid": "0x12345678",
            "size": "500000000000",
            "children": [
                {
                    "name": "sda1",
                    "path": "/dev/sda1",
                    "type": "part",
                    "fstype": "ntfs",
                    "label": "Windows",
                    "uuid": "1234567890ABCDEF",
                    "size": "500000000000",
                    "start": 2048,
                }
            ],
        }
    ]
}

SAMPLE_EFIBOOTMGR = """
BootCurrent: 0002
Timeout: 0 seconds
BootOrder: 0002,0001,0000
Boot0000* Windows Boot Manager	HD(1,GPT,c12a7328-f81f-11d2-ba4b-00a0c93ec93b,0x800,0x89000)/File(\\EFI\\Microsoft\\Boot\\bootmgfw.efi)WINDOWS.........x...B.C.D.O.B.J.E.C.T...
Boot0001  Linux Boot Manager	HD(1,GPT,c12a7328-f81f-11d2-ba4b-00a0c93ec93b,0x800,0x89000)/File(\\EFI\\systemd\\systemd-bootx64.efi)
Boot0002* Linux Bootloader	HD(1,GPT,c12a7328-f81f-11d2-ba4b-00a0c93ec93b,0x800,0x89000)/File(\\EFI\\linux\\shimx64.efi)
"""


"""
User Story 1 (US1) - Storage & Bootloader Discovery
As a rescue/live Linux operator,
I want Redivivus to discover all storage devices (SATA, NVMe, USB, Virtual VirtIO),
identify Windows installations (UEFI and Legacy), extract partition byte offsets and disk GUIDs,
and inspect NVRAM entries without relying on host-specific paths or hardware names.
"""


class TestScanner(unittest.TestCase):
    def test_parse_lsblk_json(self):
        """US1-AC1: Extract GPT partitions, roles, mount points, disk GUIDs, and byte offsets."""
        scanner = SystemScanner()
        devices = SAMPLE_LSBLK_JSON["blockdevices"]
        partitions = scanner._parse_lsblk_json(devices)

        self.assertEqual(len(partitions), 3)

        esp = partitions[0]
        self.assertEqual(esp.device, "/dev/sda1")
        self.assertEqual(esp.disk, "/dev/sda")
        self.assertEqual(esp.part_num, 1)
        self.assertTrue(esp.is_esp)
        self.assertEqual(esp.role, PartitionRole.ESP)
        self.assertEqual(esp.mount_point, "/mnt/esp")
        self.assertEqual(esp.disk_guid, "a1b2c3d4-e5f6-7a8b-9c0d-1e2f3a4b5c6d")
        self.assertEqual(esp.partition_offset, 2048 * 512)

        win = partitions[1]
        self.assertEqual(win.device, "/dev/sda2")
        self.assertEqual(win.fstype, "ntfs")
        self.assertEqual(win.role, PartitionRole.WINDOWS_OS)
        self.assertEqual(win.disk_guid, "a1b2c3d4-e5f6-7a8b-9c0d-1e2f3a4b5c6d")
        self.assertEqual(win.partition_offset, 1050624 * 512)

        linux = partitions[2]
        self.assertEqual(linux.device, "/dev/sda3")
        self.assertEqual(linux.role, PartitionRole.LINUX)
        self.assertEqual(linux.partition_offset, 210765824 * 512)

    def test_parse_nvme_lsblk_json(self):
        """US1-AC1: Parse NVMe devices (p-separated partition indexing) and offsets."""
        scanner = SystemScanner()
        devices = SAMPLE_NVME_LSBLK_JSON["blockdevices"]
        partitions = scanner._parse_lsblk_json(devices)

        self.assertEqual(len(partitions), 2)
        esp = partitions[0]
        self.assertEqual(esp.device, "/dev/nvme0n1p1")
        self.assertEqual(esp.disk, "/dev/nvme0n1")
        self.assertEqual(esp.part_num, 1)
        self.assertTrue(esp.is_esp)

        win = partitions[1]
        self.assertEqual(win.device, "/dev/nvme0n1p2")
        self.assertEqual(win.disk, "/dev/nvme0n1")
        self.assertEqual(win.part_num, 2)
        self.assertEqual(win.role, PartitionRole.WINDOWS_OS)

    def test_parse_mbr_lsblk_json(self):
        """US1-AC2: Extract MBR partitions, start sector offsets, and uint32 disk signatures."""
        scanner = SystemScanner()
        devices = SAMPLE_MBR_LSBLK_JSON["blockdevices"]
        partitions = scanner._parse_lsblk_json(devices)

        self.assertEqual(len(partitions), 1)
        win = partitions[0]
        self.assertEqual(win.device, "/dev/sda1")
        self.assertEqual(win.disk, "/dev/sda")
        self.assertEqual(win.pttype, "dos")
        self.assertEqual(win.disk_signature, 0x12345678)
        self.assertIsNone(win.disk_guid)
        self.assertEqual(win.partition_offset, 2048 * 512)

    def test_parse_efibootmgr_output(self):
        """US1-AC3: Parse standard efibootmgr boot entries and boot order sequence."""
        entries, order = SystemScanner.parse_efibootmgr_output(SAMPLE_EFIBOOTMGR)

        self.assertEqual(order, ["0002", "0001", "0000"])
        self.assertEqual(len(entries), 3)

        win_entry = entries[0]
        self.assertEqual(win_entry.boot_num, "0000")
        self.assertEqual(win_entry.label, "Windows Boot Manager")
        self.assertTrue(win_entry.active)
        self.assertEqual(win_entry.file_path, "\\EFI\\Microsoft\\Boot\\bootmgfw.efi")
        self.assertEqual(win_entry.partition_num, 1)
        self.assertTrue(win_entry.is_windows_manager())

        linux_entry = entries[1]
        self.assertFalse(linux_entry.active)

    def test_parse_efibootmgr_raw_efi_path(self):
        """US1-AC3: Parse raw escaped /\\EFI\\... firmware path syntax without regex failure."""
        sample_output = (
            "BootCurrent: 0002\n"
            "BootOrder: 0000,0005\n"
            r"Boot0000* Linux	HD(1,GPT,11111111-2222-3333-4444-555555555555,0x800,0x89800)/\EFI\linux\shimx64.efi" + "\n"
            r"Boot0005* Windows Boot Manager	HD(1,GPT,11111111-2222-3333-4444-555555555555,0x800,0x89800)/\EFI\Microsoft\Boot\bootmgfw.efi57494e444f575300"
        )
        entries, order = SystemScanner.parse_efibootmgr_output(sample_output)
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0].file_path, r"\EFI\linux\shimx64.efi")
        self.assertEqual(entries[1].file_path, r"\EFI\Microsoft\Boot\bootmgfw.efi")
        self.assertTrue(entries[1].is_windows_manager())

    def test_inspect_windows_root(self):
        """US1-AC4: Inspect Windows directory tree for ntoskrnl, winload.efi, and boot assets."""
        scanner = SystemScanner()
        with tempfile.TemporaryDirectory() as tmpdir:
            tmppath = Path(tmpdir)
            # Create simulated Windows directory tree
            win_dir = tmppath / "Windows"
            sys32_dir = win_dir / "System32"
            config_dir = sys32_dir / "config"
            boot_dir = win_dir / "Boot"
            boot_efi_dir = boot_dir / "EFI"
            boot_pcat_dir = boot_dir / "PCAT"

            boot_efi_dir.mkdir(parents=True)
            boot_pcat_dir.mkdir(parents=True)
            config_dir.mkdir(parents=True)

            (sys32_dir / "ntoskrnl.exe").write_bytes(b"MZ\x90\x00")
            (sys32_dir / "winload.efi").write_bytes(b"MZ\x90\x00")
            (sys32_dir / "winload.exe").write_bytes(b"MZ\x90\x00")
            (boot_efi_dir / "bootmgfw.efi").write_bytes(b"MZ\x90\x00")
            (boot_pcat_dir / "bootmgr").write_bytes(b"\xeb\x58\x90")
            (config_dir / "BCD-Template").write_bytes(b"regf")
            (win_dir / "license.rtf").write_text("{\\rtf1 Windows 11 Pro License Agreement}")

            part = scanner._parse_lsblk_json(SAMPLE_LSBLK_JSON["blockdevices"])[1]
            win_inst = scanner._inspect_windows_root(part, tmppath)

            self.assertIsNotNone(win_inst)
            self.assertEqual(win_inst.product_name, "Windows 11")
            self.assertTrue(win_inst.has_efi_boot_files)
            self.assertTrue(win_inst.has_pcat_boot_files)
            self.assertTrue(win_inst.has_bcd_template)
            self.assertTrue(win_inst.winload_efi_present)
            self.assertTrue(win_inst.winload_exe_present)
            self.assertTrue(win_inst.is_uefi_compatible())
            self.assertTrue(win_inst.is_legacy_compatible())

    def test_registry_version_detection_with_hivexget(self):
        """CurrentBuild decides the marketing name; DisplayVersion and EditionID join the build."""
        scanner = SystemScanner()
        with tempfile.TemporaryDirectory() as tmpdir:
            tmppath = Path(tmpdir)
            win_dir = tmppath / "Windows"
            sys32_dir = win_dir / "System32"
            config_dir = sys32_dir / "config"
            config_dir.mkdir(parents=True)
            hive = config_dir / "SOFTWARE"
            hive.write_bytes(b"regf" + b"\x00" * 32)

            fake_hivexget = tmppath / "hivexget"
            fake_hivexget.write_text(
                "#!/bin/sh\n"
                'if [ "$3" = "CurrentBuild" ]; then echo 22631\n'
                'elif [ "$3" = "DisplayVersion" ]; then echo 23H2\n'
                'elif [ "$3" = "EditionID" ]; then echo Professional\n'
                'elif [ "$3" = "ProductName" ]; then echo "Windows 10 Pro"\n'
                "fi\n"
            )
            fake_hivexget.chmod(0o755)

            env = {**os.environ, "PATH": f"{tmppath}:{os.environ.get('PATH', '')}"}
            with patch.dict(os.environ, env, clear=False):
                product, build = SystemScanner._read_windows_registry_version(sys32_dir)
                self.assertEqual(product, "Windows 11")
                self.assertEqual(build, "22631 (23H2 Professional)")

            # A build in the Windows 10 range keeps that name despite the registry string.
            fake_hivexget.write_text(
                "#!/bin/sh\n"
                'if [ "$3" = "CurrentBuild" ]; then echo 19045\n'
                'elif [ "$3" = "DisplayVersion" ]; then echo 22H2\n'
                'elif [ "$3" = "EditionID" ]; then echo Professional\n'
                'elif [ "$3" = "ProductName" ]; then echo "Windows 10 Pro"\n'
                "fi\n"
            )
            with patch.dict(os.environ, env, clear=False):
                product, build = SystemScanner._read_windows_registry_version(sys32_dir)
                self.assertEqual(product, "Windows 10")
                self.assertEqual(build, "19045 (22H2 Professional)")

    def test_partition_label_fallback_for_product_name(self):
        """Without hivexget and without license.rtf, the partition label names the install."""
        scanner = SystemScanner()
        with tempfile.TemporaryDirectory() as tmpdir:
            tmppath = Path(tmpdir)
            win_dir = tmppath / "Windows"
            sys32_dir = win_dir / "System32"
            sys32_dir.mkdir(parents=True)
            (sys32_dir / "ntoskrnl.exe").write_bytes(b"MZ\x90\x00")

            part = scanner._parse_lsblk_json(SAMPLE_LSBLK_JSON["blockdevices"])[1]
            part.label = "Windows 11"
            product, build = SystemScanner._detect_windows_version(win_dir, sys32_dir, partition_label=part.label)
            self.assertEqual(product, "Windows 11")
            self.assertIsNone(build)


if __name__ == "__main__":
    unittest.main()
