"""
Tests for the clean-room MBR boot code writer (redivivus.mbr) and its
integration into BIOS-mode recovery. The QEMU boot tests are skipped
automatically when qemu-system-x86_64 is not installed.
"""

import os
import shutil
import subprocess
import struct
import tempfile
import unittest
from pathlib import Path

from redivivus.mbr import MBR_CODE, MBR_SIGNATURE, MbrRepairer, build_mbr_sector, classify_mbr


def _sample_sector(active_part: bool = True, sig: bytes = b"\x55\xaa", boot_code: bytes = None) -> bytes:
    code = boot_code if boot_code is not None else b"\x00" * 0x1B8  # blank = needs repair
    sector = bytearray(code[:0x1B8].ljust(0x1B8, b"\x00"))
    sector += b"\x34\x12\x87\x56"   # disk signature
    sector += b"\x00\x00"           # reserved
    part = bytearray(16)
    part[0] = 0x80 if active_part else 0x00
    part[4] = 0x07                  # NTFS
    struct.pack_into("<I", part, 8, 2048)
    struct.pack_into("<I", part, 12, 2048)
    sector += part
    sector += b"\x00" * (0x1BE + 64 - len(sector))  # remaining 3 partition entries
    sector += sig
    assert len(sector) == 512
    return bytes(sector)


class TestMbrSectorAssembly(unittest.TestCase):
    def test_code_fits_in_code_area(self):
        self.assertLessEqual(len(MBR_CODE), 0x1B8)

    def test_build_preserves_disk_signature_and_table(self):
        original = _sample_sector()
        new = build_mbr_sector(original)
        self.assertEqual(new[0x1B8:0x1BE], original[0x1B8:0x1BE])  # disk sig + reserved
        self.assertEqual(new[0x1BE:0x1FE], original[0x1BE:0x1FE])  # partition table
        self.assertEqual(new[0x1FE:0x200], MBR_SIGNATURE)
        self.assertTrue(new.startswith(MBR_CODE))

    def test_build_rejects_wrong_size(self):
        with self.assertRaises(ValueError):
            build_mbr_sector(b"\x00" * 100)

    def test_classify(self):
        self.assertEqual(classify_mbr(build_mbr_sector(_sample_sector())), "redivivus")
        self.assertEqual(classify_mbr(b"\x00" * 512), "blank")
        foreign = bytearray(_sample_sector(boot_code=b"\xEB\x3C\x90"))  # foreign boot loader
        self.assertEqual(classify_mbr(bytes(foreign)), "foreign")


class TestMbrRepairer(unittest.TestCase):
    def _image(self, path, **kwargs):
        Path(path).write_bytes(_sample_sector(**kwargs))

    def test_install_writes_code_and_preserves_table(self):
        with tempfile.TemporaryDirectory() as tmp:
            img = os.path.join(tmp, "disk.img")
            self._image(img)
            backup_dir = os.path.join(tmp, "backups")
            ok, actions, errors = MbrRepairer(backup_dir=backup_dir).install(img, pttype="dos")
            self.assertTrue(ok, errors)
            written = Path(img).read_bytes()
            self.assertTrue(written.startswith(MBR_CODE))
            self.assertEqual(written[0x1B8:0x1BE], b"\x34\x12\x87\x56\x00\x00")
            self.assertTrue(any("backup" in a.lower() for a in actions))
            # A backup file was created outside the image
            backups = list(Path(backup_dir).glob("mbr-*.bin"))
            self.assertEqual(len(backups), 1)

    def test_install_skips_gpt(self):
        with tempfile.TemporaryDirectory() as tmp:
            img = os.path.join(tmp, "disk.img")
            self._image(img)
            before = Path(img).read_bytes()
            ok, actions, errors = MbrRepairer().install(img, pttype="gpt")
            self.assertTrue(ok)
            self.assertEqual(errors, [])
            self.assertEqual(Path(img).read_bytes(), before)

    def test_install_skips_gpt_protective_mbr(self):
        with tempfile.TemporaryDirectory() as tmp:
            img = os.path.join(tmp, "disk.img")
            sector = bytearray(_sample_sector())
            # Mark first partition entry as GPT protective (0xEE)
            sector[0x1BE + 4] = 0xEE
            Path(img).write_bytes(bytes(sector))
            ok, actions, errors = MbrRepairer().install(img, pttype="dos")
            self.assertTrue(ok)
            self.assertTrue(any("protective" in a.lower() or "GPT" in a for a in actions))

    def test_foreign_boot_code_requires_force(self):
        with tempfile.TemporaryDirectory() as tmp:
            img = os.path.join(tmp, "disk.img")
            sector = bytearray(_sample_sector())
            sector[0] = 0xEB  # not our code -> foreign
            Path(img).write_bytes(bytes(sector))
            before = Path(img).read_bytes()

            ok, actions, errors = MbrRepairer().install(img, pttype="dos", backup=False)
            self.assertTrue(ok)
            self.assertEqual(Path(img).read_bytes(), before, "foreign MBR must not be overwritten without force")
            self.assertTrue(any("third-party" in a for a in actions))

            ok, actions, errors = MbrRepairer().install(img, pttype="dos", force=True, backup=False)
            self.assertTrue(ok)
            self.assertTrue(Path(img).read_bytes().startswith(MBR_CODE))

    def test_backup_failure_aborts_before_writing(self):
        with tempfile.TemporaryDirectory() as tmp:
            img = os.path.join(tmp, "disk.img")
            self._image(img)
            before = Path(img).read_bytes()
            # /proc cannot be created -> backup must fail
            ok, actions, errors = MbrRepairer(backup_dir="/proc/redivivus-cannot-exist").install(
                img, pttype="dos"
            )
            self.assertFalse(ok)
            self.assertTrue(errors)
            self.assertEqual(Path(img).read_bytes(), before)

    def test_existing_redivivus_mbr_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            img = os.path.join(tmp, "disk.img")
            Path(img).write_bytes(build_mbr_sector(_sample_sector()))
            ok, actions, errors = MbrRepairer().install(img, pttype="dos", backup=False)
            self.assertTrue(ok)
            self.assertTrue(any("already" in a.lower() for a in actions))

    def test_broken_signature_is_repaired(self):
        """A garbage code area with a missing 0x55AA cannot boot at all: repair it."""
        with tempfile.TemporaryDirectory() as tmp:
            img = os.path.join(tmp, "disk.img")
            sector = bytearray(_sample_sector(boot_code=b"\xE9" * 0x1B8, sig=b"\x00\x00"))
            Path(img).write_bytes(bytes(sector))
            ok, actions, errors = MbrRepairer().install(img, pttype="dos", backup=False)
            self.assertTrue(ok, errors)
            self.assertTrue(Path(img).read_bytes().startswith(MBR_CODE))
            self.assertTrue(any("0x55AA" in a for a in actions))

    def test_garbage_code_with_valid_signature_is_preserved(self):
        """Foreign code with a valid signature may still work; the tool cannot prove it dead."""
        with tempfile.TemporaryDirectory() as tmp:
            img = os.path.join(tmp, "disk.img")
            sector = bytearray(_sample_sector(boot_code=b"\xE9" * 0x1B8))
            Path(img).write_bytes(bytes(sector))
            before = Path(img).read_bytes()
            ok, actions, errors = MbrRepairer().install(img, pttype="dos", backup=False)
            self.assertTrue(ok)
            self.assertEqual(Path(img).read_bytes(), before)
            self.assertTrue(any("--force-mbr" in a for a in actions))

    def test_our_code_without_active_entry_gets_no_write(self):
        """Our loader is installed but no partition is active: no code write fixes that."""
        with tempfile.TemporaryDirectory() as tmp:
            img = os.path.join(tmp, "disk.img")
            sector = bytearray(build_mbr_sector(_sample_sector()))
            sector[0x1BE + 0] = 0x00  # clear the active flag
            Path(img).write_bytes(bytes(sector))
            before = Path(img).read_bytes()
            ok, actions, errors = MbrRepairer().install(img, pttype="dos", backup=False)
            self.assertTrue(ok)
            self.assertEqual(Path(img).read_bytes(), before)
            self.assertTrue(any("active" in a.lower() for a in actions))

    def test_active_entry_must_be_the_windows_partition(self):
        """A loader that would chainload a foreign active partition is a failed repair."""
        with tempfile.TemporaryDirectory() as tmp:
            img = os.path.join(tmp, "disk.img")
            self._image(img)
            ok, actions, errors = MbrRepairer().install(
                img, pttype="dos", backup=False, expected_active=2
            )
            self.assertFalse(ok)
            self.assertTrue(any("active" in e for e in errors))


@unittest.skipUnless(shutil.which("qemu-system-x86_64"), "qemu-system-x86_64 not available")
class TestMbrBootInQemu(unittest.TestCase):
    """Boot the written MBR in QEMU with a synthetic VBR that prints OK."""

    def _make_image(self, path, active=True):
        from redivivus.mbr import MBR_CODE

        img = bytearray(4 * 1024 * 1024)
        mbr = bytearray(MBR_CODE.ljust(0x1B8, b"\x00"))
        mbr += b"\x78\x56\x34\x12"  # disk signature
        mbr += b"\x00\x00"
        part = bytearray(16)
        part[0] = 0x80 if active else 0x00
        part[4] = 0x07
        struct.pack_into("<I", part, 8, 2048)
        struct.pack_into("<I", part, 12, 2048)
        mbr += part
        mbr += b"\x00" * 48
        mbr += MBR_SIGNATURE
        img[:512] = mbr

        vbr = bytearray(512)
        vbr[0:3] = b"\xEB\x3C\x90"
        vbr[3:11] = b"NTFS    "
        stub = bytes([
            0xBA, 0xE9, 0x00,  # mov dx, 0xe9
            0xB0, 0x4F, 0xEE,  # mov al, 'O'; out dx, al
            0xB0, 0x4B, 0xEE,  # mov al, 'K'; out dx, al
            0xEB, 0xFE,        # jmp $
        ])
        vbr[0x3E:0x3E + len(stub)] = stub
        vbr[510:512] = MBR_SIGNATURE
        img[2048 * 512:2048 * 512 + 512] = vbr
        Path(path).write_bytes(bytes(img))

    def _boot(self, image, timeout=8):
        # The test VBR halts forever, so QEMU never exits on its own: run it with
        # a timeout and read whatever reached the debugcon (stdio) device.
        try:
            proc = subprocess.run(
                [
                    "qemu-system-x86_64",
                    "-drive", f"format=raw,file={image},if=ide",
                    "-device", "isa-debugcon,iobase=0xe9,chardev=dbg",
                    "-chardev", "stdio,id=dbg",
                    "-display", "none",
                    "-no-reboot",
                ],
                capture_output=True,
                timeout=timeout,
            )
            return proc.stdout
        except subprocess.TimeoutExpired as ex:
            return ex.stdout or b""

    def test_boots_active_partition(self):
        with tempfile.TemporaryDirectory() as tmp:
            img = os.path.join(tmp, "disk.img")
            self._make_image(img, active=True)
            out = self._boot(img)
            self.assertIn(b"OK", out)

    def test_no_active_partition_reports_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            img = os.path.join(tmp, "disk.img")
            self._make_image(img, active=False)
            out = self._boot(img)
            self.assertIn(b"No active partition", out)


if __name__ == "__main__":
    unittest.main()

if __name__ == '__main__':
    unittest.main()
