"""
MBR (Master Boot Record) boot code repair for legacy BIOS Windows boot recovery.

This module ships an original, hand-written 16-bit real-mode boot loader
(assembly source in mbr.asm, assembled output embedded as MBR_CODE below).
It is *not* Microsoft code and contains no bytes from bootsect.exe or any
other Microsoft binary; the load mechanism it implements is the standard,
publicly documented one: scan the four primary partition entries at
0x7dbe for the 0x80 boot flag, load the active partition's boot sector
(VBR) at 0x0000:0x7c00 via int 13h EDD packet read, and jump to it.

Behavior on write, matching Microsoft bootsect.exe's layout contract:
  - bytes 0x000-0x1B7 (boot code)      are replaced with our code
  - bytes 0x1B8-0x1BB (disk signature) are preserved
  - bytes 0x1BC-0x1BD (reserved)       are preserved
  - bytes 0x1BE-0x1FD (partition table) are preserved
  - bytes 0x1FE-0x1FF (signature)      are set to 0x55 0xAA

The partition table and disk signature are never touched. Writing is refused
on GPT disks (protective MBR must not be modified) and is limited to boot code
that is *provably* unable to boot — a missing 0x55AA signature or a blank code
area. Third-party boot code (e.g. GRUB) cannot be proven broken from the MBR
alone, so it is preserved unless force=True, and a disk whose firmware already
has a boot chain is never silently replaced with one of our own.
"""

import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Tuple

MBR_CODE = bytes([
    # relocation prologue: copy 512 bytes 0x7c00 -> 0x0600, then jump there
    0xfa, 0x31, 0xc0, 0x8e, 0xd8, 0x8e, 0xc0, 0x8e, 0xd0, 0xbc, 0x00, 0x7c,
    0xbe, 0x00, 0x7c, 0xbf, 0x00, 0x06, 0xb9, 0x00, 0x01, 0xfc, 0xf2, 0xa5,
    0xbc, 0x00, 0x06, 0xfb, 0xea, 0x21, 0x06, 0x00, 0x00, 0x88, 0x16, 0xb6,
    0x06, 0xbe, 0xbe, 0x7d, 0xb9, 0x04, 0x00, 0x80, 0x3c, 0x80, 0x74, 0x0e,
    0x83, 0xc6, 0x10, 0xe2, 0xf6, 0xbe, 0x8e, 0x06, 0xe8, 0x41, 0x00, 0xf4,
    0xeb, 0xfe, 0xc7, 0x06, 0xb9, 0x06, 0x01, 0x00, 0xc7, 0x06, 0xbb, 0x06,
    0x00, 0x7c, 0xc7, 0x06, 0xbd, 0x06, 0x00, 0x00, 0x66, 0x8b, 0x44, 0x08,
    0x66, 0xa3, 0xbf, 0x06, 0x66, 0xc7, 0x06, 0xc3, 0x06, 0x00, 0x00, 0x00,
    0x00, 0xbe, 0xb7, 0x06, 0x8a, 0x16, 0xb6, 0x06, 0xb4, 0x42, 0xcd, 0x13,
    0x72, 0x05, 0xea, 0x00, 0x7c, 0x00, 0x00, 0xbe, 0xa4, 0x06, 0xe8, 0x03,
    0x00, 0xe9, 0xbf, 0xff, 0xba, 0xe9, 0x00, 0xac, 0x08, 0xc0, 0x74, 0x09,
    0xee, 0xb4, 0x0e, 0xb7, 0x00, 0xcd, 0x10, 0xeb, 0xf2, 0xc3, 0x4e, 0x6f,
    0x20, 0x61, 0x63, 0x74, 0x69, 0x76, 0x65, 0x20, 0x70, 0x61, 0x72, 0x74,
    0x69, 0x74, 0x69, 0x6f, 0x6e, 0x0d, 0x0a, 0x00, 0x44, 0x69, 0x73, 0x6b,
    0x20, 0x72, 0x65, 0x61, 0x64, 0x20, 0x65, 0x72, 0x72, 0x6f, 0x72, 0x0d,
    0x0a, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
])

SECTOR_SIZE = 512
DISK_SIGNATURE_OFFSET = 0x1B8
PART_TABLE_OFFSET = 0x1BE
SIGNATURE_OFFSET = 0x1FE
MBR_SIGNATURE = b"\x55\xaa"
CODE_LEN = 0x1B8  # everything before the disk signature gets replaced
PART_ENTRY_SIZE = 16
PRIMARY_ENTRY_COUNT = 4


def build_mbr_sector(original: bytes) -> bytes:
    """Splice our boot code into a 512-byte sector, preserving disk signature and partition table."""
    if len(original) != SECTOR_SIZE:
        raise ValueError("expected a 512-byte sector")
    sector = bytearray(MBR_CODE.ljust(CODE_LEN, b"\x00"))
    sector += original[DISK_SIGNATURE_OFFSET:PART_TABLE_OFFSET]  # disk signature + reserved
    sector += original[PART_TABLE_OFFSET:SIGNATURE_OFFSET]       # partition table
    sector += MBR_SIGNATURE
    return bytes(sector)


def classify_mbr(sector: bytes) -> str:
    """Classify the boot code already in the sector: 'redivivus', 'blank', or 'foreign'."""
    if len(sector) != SECTOR_SIZE:
        raise ValueError("expected a 512-byte sector")
    code = sector[:CODE_LEN]
    ours = MBR_CODE.ljust(CODE_LEN, b"\x00")
    if code == ours:
        return "redivivus"
    if not any(code):
        return "blank"
    return "foreign"

def signature_valid(sector: bytes) -> bool:
    """True if the sector ends with the 0x55AA signature a BIOS refuses to boot without."""
    if len(sector) != SECTOR_SIZE:
        raise ValueError("expected a 512-byte sector")
    return sector[SIGNATURE_OFFSET:SIGNATURE_OFFSET + 2] == MBR_SIGNATURE

def active_primary_entries(sector: bytes) -> List[int]:
    """1-based indices of primary partition entries carrying the 0x80 active flag."""
    if len(sector) != SECTOR_SIZE:
        raise ValueError("expected a 512-byte sector")
    out = []
    for i in range(PRIMARY_ENTRY_COUNT):
        entry = sector[PART_TABLE_OFFSET + i * PART_ENTRY_SIZE: PART_TABLE_OFFSET + (i + 1) * PART_ENTRY_SIZE]
        if entry[0] & 0x80:
            out.append(i + 1)
    return out

@dataclass
class MbrAssessment:
    """Read-only verdict on an MBR sector: can this disk provably not boot Windows?"""

    classification: str              # redivivus | blank | foreign
    signature_valid: bool
    active_entries: List[int] = field(default_factory=list)
    needs_code_repair: bool = False   # boot code has to be written
    write_reason: Optional[str] = None
    skip_reason: Optional[str] = None

def assess_mbr(sector: bytes, force: bool = False) -> MbrAssessment:
    """Decide whether the MBR boot code should be written.

    Repair is limited to what is *provably* broken, so a boot chain the tool
    cannot prove dead is never destroyed:

      - missing 0x55AA signature -> provably unbootable (the firmware refuses it) -> repair
      - blank code area          -> provably no loader present                         -> repair
      - third-party boot code    -> unprovable either way                              -> leave alone unless force
      - our own code             -> nothing to write (the active flag is a separate concern)
    """
    kind = classify_mbr(sector)
    sig = signature_valid(sector)
    active = active_primary_entries(sector)

    if not sig:
        return MbrAssessment(
            classification=kind,
            signature_valid=sig,
            active_entries=active,
            needs_code_repair=True,
            write_reason="MBR boot signature (0x55AA) is missing; the firmware will not boot this disk at all",
        )
    if kind == "blank":
        return MbrAssessment(
            classification=kind,
            signature_valid=sig,
            active_entries=active,
            needs_code_repair=True,
            write_reason="MBR boot code area is blank; no boot loader is present",
        )
    if kind == "foreign":
        return MbrAssessment(
            classification=kind,
            signature_valid=sig,
            active_entries=active,
            needs_code_repair=force,
            write_reason=("third-party boot code will be overwritten (--force-mbr)" if force else None),
            skip_reason=(
                None if force else
                "MBR carries third-party boot code (e.g. GRUB) and is left untouched: the tool "
                "cannot prove it is broken from the MBR alone. Re-run with --force-mbr to "
                "replace it with the Windows-compatible loader."
            ),
        )
    return MbrAssessment(
        classification=kind,
        signature_valid=sig,
        active_entries=active,
        needs_code_repair=False,
        skip_reason=(
            "Redivivus MBR boot code already in place"
            if active else
            "Redivivus MBR boot code already in place, but no partition carries the active "
            "flag (0x80); the loader can only chainload the active partition"
        ),
    )


def has_gpt_protective_mbr(sector: bytes) -> bool:
    """True if the protective MBR carries a GPT (0xEE) partition entry."""
    if len(sector) != SECTOR_SIZE:
        raise ValueError("expected a 512-byte sector")
    for i in range(4):
        entry = sector[PART_TABLE_OFFSET + i * 16: PART_TABLE_OFFSET + i * 16 + 16]
        if entry[4] == 0xEE:
            return True
    return False


class MbrRepairer:
    """Writes and verifies MBR boot code on a whole-disk device."""

    def __init__(self, backup_dir: Optional[str] = None):
        self.backup_dir = backup_dir

    @staticmethod
    def read_sector(path: str) -> bytes:
        with open(path, "rb", buffering=0) as f:
            data = f.read(SECTOR_SIZE)
        if len(data) != SECTOR_SIZE:
            raise IOError(f"cannot read 512 bytes from {path}")
        return data

    def backup_sector(self, disk: str, backup_dir: Optional[str] = None) -> Optional[Path]:
        """Copy the current MBR sector to a backup location outside the disk."""
        from redivivus.deployer import BootDeployer

        try:
            sector = self.read_sector(disk)
        except OSError:
            return None
        parent = Path(backup_dir) if backup_dir else (Path(self.backup_dir) if self.backup_dir else BootDeployer.default_backup_parent())
        try:
            parent.mkdir(parents=True, exist_ok=True)
        except OSError:
            return None
        safe_name = disk.strip("/").replace("/", "_")
        backup = parent / f"mbr-{safe_name}-{time.strftime('%Y%m%d_%H%M%S')}.bin"
        try:
            backup.write_bytes(sector)
            return backup
        except OSError:
            return None

    def install(
        self,
        disk: str,
        *,
        pttype: Optional[str] = None,
        force: bool = False,
        backup: bool = True,
        backup_dir: Optional[str] = None,
        dry_run: bool = False,
        expected_active: Optional[int] = None,
    ) -> Tuple[bool, List[str], List[str]]:
        """Write the Redivivus MBR boot code to a whole-disk device.

        The write happens only when the current MBR is provably unable to boot
        (see assess_mbr): a working third-party loader is preserved unless
        force=True. expected_active verifies after writing that the partition
        the loader will chainload (the 0x80 entry) is the given one.

        Returns (success, actions, errors).
        """
        actions: List[str] = []
        errors: List[str] = []

        if pttype and pttype.lower() == "gpt":
            actions.append(
                f"Skipping MBR repair: {disk} uses GPT (protective MBR; the EFI System "
                "Partition chainloads Windows directly, MBR code is unused)"
            )
            return True, actions, errors

        try:
            sector = self.read_sector(disk)
        except OSError as ex:
            return False, actions, [f"Cannot read MBR of {disk}: {ex}"]

        if has_gpt_protective_mbr(sector):
            actions.append(
                f"Skipping MBR repair: {disk} carries a GPT protective MBR "
                "(GPT disks do not use MBR boot code)"
            )
            return True, actions, errors

        state = assess_mbr(sector, force=force)
        if not state.needs_code_repair:
            actions.append(state.skip_reason or "MBR boot code does not need repair")
            return True, actions, errors
        if state.write_reason:
            actions.append(f"MBR repair needed: {state.write_reason}")

        new_sector = build_mbr_sector(sector)
        if new_sector == sector:
            actions.append("MBR already matches the expected layout; nothing to do")
            return True, actions, errors

        if dry_run:
            actions.append(f"Would write {len(MBR_CODE)} bytes of MBR boot code to {disk} (sector 0)")
            return True, actions, errors

        if backup:
            backup_path = self.backup_sector(disk, backup_dir)
            if backup_path is None:
                errors.append(
                    f"Could not back up the current MBR of {disk}; aborting without writing. "
                    "Re-run with --no-backup to skip the backup step."
                )
                return False, actions, errors
            actions.append(f"Backup of current MBR saved to {backup_path}")

        try:
            with open(disk, "r+b", buffering=0) as f:
                f.seek(0)
                f.write(new_sector)
                os.fsync(f.fileno())
        except OSError as ex:
            return False, actions, [f"Failed to write MBR to {disk}: {ex}"]

        try:
            readback = self.read_sector(disk)
        except OSError as ex:
            return False, actions, [f"Wrote MBR to {disk} but could not read it back for verification: {ex}"]
        if readback != new_sector:
            return False, actions, [
                f"MBR verification failed for {disk}: bytes read back differ from what was written"
            ]
        if expected_active is not None:
            active = active_primary_entries(readback)
            if active != [expected_active]:
                return False, actions, [
                    f"MBR verification failed for {disk}: the loader would chainload active "
                    f"partition(s) {active}, not the Windows partition {expected_active}"
                ]

        actions.append(
            f"Wrote MBR boot code to {disk} (partition table and disk signature preserved)"
        )
        return True, actions, errors

    def inspect(self, disk: str) -> dict:
        """Read-only classification of the current MBR boot code."""
        try:
            sector = self.read_sector(disk)
        except OSError as ex:
            return {"error": str(ex)}
        return {
            "classification": classify_mbr(sector),
            "gpt_protective": has_gpt_protective_mbr(sector),
            "signature_valid": signature_valid(sector),
            "active_primary_entries": active_primary_entries(sector),
        }
