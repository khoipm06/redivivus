"""
Post-recovery integrity verification for Windows bootloader repair.

Split out of engine.py: read-only checks over the deployed artifacts.
Each check returns a VerificationCheck; severity "ERROR" gates overall success.
"""

from pathlib import Path
from typing import List, Optional

from redivivus.bcd import BcdManager
from redivivus.mbr import active_primary_entries, classify_mbr, signature_valid
from redivivus.models import PartitionInfo, VerificationCheck

def pe_image_ok(path: Path) -> bool:
    """Minimal PE sanity check: MZ signature and PE\\0\\0 at the e_lfanew offset."""
    try:
        with open(path, "rb") as f:
            head = f.read(64)
            if len(head) < 64 or head[:2] != b"MZ":
                return False
            e_lfanew = int.from_bytes(head[0x3C:0x40], "little")
            f.seek(e_lfanew)
            return f.read(4) == b"PE\x00\x00"
    except OSError:
        return False

def verify_uefi_recovery(
    bcd: BcdManager,
    esp_root: Path,
    check_fallback: bool = True,
    esp_partition: Optional[PartitionInfo] = None,
    windows_partition: Optional[PartitionInfo] = None,
) -> List[VerificationCheck]:
    """Runs post-recovery integrity checks on the ESP."""
    checks: List[VerificationCheck] = []

    bootmgfw = esp_root / "EFI" / "Microsoft" / "Boot" / "bootmgfw.efi"
    if bootmgfw.exists() and bootmgfw.stat().st_size > 0 and pe_image_ok(bootmgfw):
        checks.append(
            VerificationCheck(
                name="Windows Boot Manager EFI Binary",
                passed=True,
                details=f"Present at {bootmgfw} ({bootmgfw.stat().st_size} bytes, valid PE image)",
            )
        )
    elif bootmgfw.exists():
        checks.append(
            VerificationCheck(
                name="Windows Boot Manager EFI Binary",
                passed=False,
                details=f"bootmgfw.efi exists at {bootmgfw} but is not a valid PE image",
                severity="ERROR",
            )
        )
    else:
        checks.append(
            VerificationCheck(
                name="Windows Boot Manager EFI Binary",
                passed=False,
                details="bootmgfw.efi is missing or empty in EFI/Microsoft/Boot/",
                severity="ERROR",
            )
        )

    boot_sdi = esp_root / "EFI" / "Microsoft" / "Boot" / "boot.sdi"
    if boot_sdi.exists() and boot_sdi.stat().st_size > 0:
        checks.append(
            VerificationCheck(
                name="boot.sdi (Windows Recovery/PE support)",
                passed=True,
                details=f"Present at {boot_sdi}",
                severity="INFO",
            )
        )
    else:
        checks.append(
            VerificationCheck(
                name="boot.sdi (Windows Recovery/PE support)",
                passed=False,
                details="boot.sdi missing; Windows may still boot, but WinRE/WinPE boot media will fail",
                severity="WARNING",
            )
        )

    bcd_file = esp_root / "EFI" / "Microsoft" / "Boot" / "BCD"
    bcd_info = bcd.inspect_bcd(bcd_file)
    bcd_problems = []
    if not bcd_info["valid_hive"]:
        bcd_problems.append("not a valid registry hive")
    for part, label in ((esp_partition, "ESP"), (windows_partition, "Windows partition")):
        if not (part and part.part_uuid):
            continue
        guid_state = bcd.bcd_contains_guid(bcd_file, part.part_uuid)
        if guid_state is False:
            bcd_problems.append(f"{label} GUID {part.part_uuid} not found (device elements point elsewhere)")
        # None means the partition ID is not a 128-bit GUID (e.g. MBR) — check skipped

    if not bcd_problems and bcd_info["has_bootmgr_guid"]:
        checks.append(
            VerificationCheck(
                name="BCD Registry Hive",
                passed=True,
                details=f"Valid, configured BCD hive at {bcd_file} ({bcd_info['size_bytes']} bytes)",
            )
        )
    else:
        checks.append(
            VerificationCheck(
                name="BCD Registry Hive",
                passed=False,
                details="BCD hive failed verification: " + "; ".join(bcd_problems or ["missing BootManager entries"]),
                severity="ERROR",
            )
        )

    if check_fallback:
        fallback = esp_root / "EFI" / "Boot" / "bootx64.efi"
        if fallback.exists() and fallback.stat().st_size > 0:
            checks.append(
                VerificationCheck(
                    name="UEFI Fallback Loader (bootx64.efi)",
                    passed=True,
                    details=f"Present at {fallback}",
                    severity="INFO",
                )
            )
        else:
            checks.append(
                VerificationCheck(
                    name="UEFI Fallback Loader (bootx64.efi)",
                    passed=False,
                    details="Fallback loader is missing in EFI/Boot/",
                    severity="WARNING",
                )
            )

    return checks

def verify_legacy_recovery(
    bcd: BcdManager,
    boot_root: Path,
    windows_partition: Optional[PartitionInfo] = None,
) -> List[VerificationCheck]:
    """Runs post-recovery integrity checks on active legacy partition."""
    checks: List[VerificationCheck] = []

    bootmgr = boot_root / "bootmgr"
    if bootmgr.exists() and bootmgr.stat().st_size > 1024:
        checks.append(
            VerificationCheck(
                name="Legacy bootmgr Executable",
                passed=True,
                details=f"Present at {bootmgr} ({bootmgr.stat().st_size} bytes)",
            )
        )
    else:
        checks.append(
            VerificationCheck(
                name="Legacy bootmgr Executable",
                passed=False,
                details="bootmgr is missing at partition root",
                severity="ERROR",
            )
        )

    bcd_file = boot_root / "Boot" / "BCD"
    bcd_info = bcd.inspect_bcd(bcd_file)
    if bcd_info["valid_hive"] and bcd_info["has_bootmgr_guid"]:
        checks.append(
            VerificationCheck(
                name="Legacy BCD Registry Hive",
                passed=True,
                details=f"Valid legacy BCD hive with Boot Manager at {bcd_file}",
            )
        )
    else:
        checks.append(
            VerificationCheck(
                name="Legacy BCD Registry Hive",
                passed=False,
                details="BCD hive is missing, corrupt, or missing Boot Manager entries in /Boot/",
                severity="ERROR",
            )
        )

    # Check supporting PCAT files
    sdi_file = boot_root / "Boot" / "boot.sdi"
    if sdi_file.exists():
        checks.append(
            VerificationCheck(
                name="PCAT Supporting Assets (boot.sdi)",
                passed=True,
                details=f"Present at {sdi_file}",
                severity="INFO",
            )
        )

    # Check MBR boot code (BIOS only)
    mbr_kind: Optional[str] = None
    if windows_partition and windows_partition.pttype == "dos":
        disk = getattr(windows_partition, "disk", None)
        if disk:
            try:
                with open(disk, "rb", buffering=0) as fh:
                    sector = fh.read(512)
                if len(sector) != 512:
                    raise OSError("short read")
                mbr_kind = classify_mbr(sector)
                active = active_primary_entries(sector)
                if not signature_valid(sector):
                    checks.append(
                        VerificationCheck(
                            name="MBR Boot Code",
                            passed=False,
                            details=f"MBR boot signature (0x55AA) missing on {disk}; the firmware will not boot this disk",
                            severity="ERROR",
                        )
                    )
                elif mbr_kind == "blank":
                    checks.append(
                        VerificationCheck(
                            name="MBR Boot Code",
                            passed=False,
                            details=f"MBR boot code on {disk} is blank; no boot loader is present",
                            severity="ERROR",
                        )
                    )
                elif mbr_kind == "redivivus":
                    if not active:
                        checks.append(
                            VerificationCheck(
                                name="MBR Boot Code",
                                passed=False,
                                details=f"Redivivus MBR loader on {disk} has no active partition to chainload",
                                severity="ERROR",
                            )
                        )
                    else:
                        checks.append(
                            VerificationCheck(
                                name="MBR Boot Code",
                                passed=True,
                                details=f"Redivivus MBR loader on {disk}, active partition {active[0]}",
                                severity="INFO",
                            )
                        )
                else:
                    checks.append(
                        VerificationCheck(
                            name="MBR Boot Code",
                            passed=True,
                            details=(
                                f"Third-party MBR boot code on {disk}; the tool cannot verify its "
                                f"bootability from the MBR alone, so it was left untouched"
                            ),
                            severity="WARNING",
                        )
                    )
            except OSError as ex:
                checks.append(
                    VerificationCheck(
                        name="MBR Boot Code",
                        passed=True,
                        details=f"Unable to read {disk} to verify MBR boot code: {ex}",
                        severity="INFO",
                    )
                )

    # Check MBR boot flag if partition info is known
    if windows_partition and windows_partition.pttype == "dos":
        # With the Redivivus loader the flag selects the partition that gets chainloaded,
        # so a missing flag is a broken boot chain. A third-party loader may not need it.
        severity = "ERROR" if mbr_kind == "redivivus" else "WARNING"
        checks.append(
            VerificationCheck(
                name="MBR Active Boot Flag",
                passed=windows_partition.is_boot_flag,
                details=f"Partition {windows_partition.device} has boot flag active"
                if windows_partition.is_boot_flag
                else f"Partition {windows_partition.device} missing boot flag"
                + ("; the Redivivus MBR loader would chainload another partition" if mbr_kind == "redivivus" else ""),
                severity="INFO" if windows_partition.is_boot_flag else severity,
            )
        )

    return checks
