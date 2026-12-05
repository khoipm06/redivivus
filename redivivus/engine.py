"""
Core orchestrator: generates recovery plans, coordinates safety backups,
deploys boot assets, patches BCD, updates NVRAM, and verifies recovery integrity.
"""

import os
import shutil
from pathlib import Path
from typing import List, Optional

from redivivus.bcd import BcdManager
from redivivus.deployer import BootDeployer
from redivivus.models import (
    ActionItem,
    BootMode,
    PartitionInfo,
    RecoveryPlan,
    RecoveryResult,
    VerificationCheck,
    WindowsInstallation,
)
from redivivus.mbr import MbrRepairer, MBR_SIGNATURE, SIGNATURE_OFFSET, classify_mbr
from redivivus.nvram import NvramManager


class _EarlyExit(Exception):
    """Abort recovery before any destructive step; errors were already recorded."""


class RecoveryEngine:
    """Orchestrates end-to-end Windows bootloader recovery."""

    def __init__(
        self,
        bcd_manager: Optional[BcdManager] = None,
        deployer: Optional[BootDeployer] = None,
        nvram_manager: Optional[NvramManager] = None,
    ):
        self.bcd = bcd_manager or BcdManager()
        self.deployer = deployer or BootDeployer()
        self.nvram = nvram_manager or NvramManager()
        self.mbr = MbrRepairer()

    def build_plan(
        self,
        windows: WindowsInstallation,
        esp: Optional[PartitionInfo] = None,
        boot_mode: BootMode = BootMode.UEFI,
        install_fallback: bool = True,
        force_fallback: bool = False,
        update_nvram: bool = True,
        set_first: bool = False,
        backup_esp: bool = True,
        dry_run: bool = False,
        backup_dir: Optional[str] = None,
        fix_mbr: bool = True,
        force_mbr: bool = False,
    ) -> RecoveryPlan:
        """Constructs an atomic, step-by-step recovery plan."""
        actions: List[ActionItem] = []

        if boot_mode == BootMode.UEFI:
            if not esp:
                raise ValueError("An EFI System Partition (ESP) is required for UEFI recovery.")

            # 1. Backup action
            if backup_esp:
                actions.append(
                    ActionItem(
                        category="Backup",
                        description=f"Create timestamped backup of existing EFI/Microsoft directory on {esp.device}",
                        target_path=f"{esp.mount_point or esp.device}/EFI/Microsoft",
                    )
                )

            # 2. Deploy boot files
            actions.append(
                ActionItem(
                    category="Deploy",
                    description=f"Deploy Windows UEFI boot binaries (bootmgfw.efi, bootmgr.efi, boot.sdi) from {windows.partition.device}",
                    target_path=f"{esp.mount_point or esp.device}/EFI/Microsoft/Boot/",
                )
            )

            # 3. Fonts and locales
            actions.append(
                ActionItem(
                    category="Deploy",
                    description="Deploy boot fonts and localized MUI resource directories",
                    target_path=f"{esp.mount_point or esp.device}/EFI/Microsoft/Boot/Fonts/",
                )
            )

            # 4. BCD Hive
            actions.append(
                ActionItem(
                    category="BCD",
                    description=f"Deploy and configure Windows BCD registry hive (targeting OS on {windows.partition.device})",
                    target_path=f"{esp.mount_point or esp.device}/EFI/Microsoft/Boot/BCD",
                )
            )

            # 5. Fallback loader
            if install_fallback:
                fb_desc = (
                    "Install or force overwrite UEFI fallback loader (EFI/Boot/bootx64.efi)"
                    if force_fallback
                    else "Install standard UEFI fallback loader (EFI/Boot/bootx64.efi, preserving existing GRUB/shim)"
                )
                actions.append(
                    ActionItem(
                        category="Fallback",
                        description=fb_desc,
                        target_path=f"{esp.mount_point or esp.device}/EFI/Boot/bootx64.efi",
                    )
                )

            # 6. NVRAM
            if update_nvram:
                nvram_desc = (
                    f"Register and prioritize 'Windows Boot Manager' entry via efibootmgr on {esp.disk} part {esp.part_num}"
                    if set_first
                    else f"Register 'Windows Boot Manager' entry via efibootmgr on {esp.disk} part {esp.part_num} (preserving existing boot order)"
                )
                actions.append(
                    ActionItem(
                        category="NVRAM",
                        description=nvram_desc,
                        command=f"efibootmgr -c -d {esp.disk} -p {esp.part_num} -L 'Windows Boot Manager' -l '\\EFI\\Microsoft\\Boot\\bootmgfw.efi'",
                    )
                )

        else:
            # 1. Active boot flag on partition (MBR practice)
            disk = windows.partition.disk
            part_num = windows.partition.part_num
            if windows.partition.pttype == "dos" and not windows.partition.is_boot_flag:
                actions.append(
                    ActionItem(
                        category="MBR",
                        description=f"Set bootable/active flag on MBR partition {windows.partition.device}",
                        command=f"parted -s {disk} set {part_num} boot on",
                    )
                )

            # 1b. Repair MBR boot code (BIOS / MBR-partitioned disks only)
            if fix_mbr and windows.partition.pttype == "dos":
                actions.append(
                    ActionItem(
                        category="MBR",
                        description=(
                            f"Write MBR boot code to {disk} (preserves disk signature and partition table; "
                            "skipped when a foreign boot loader such as GRUB is present, unless --force-mbr)"
                        ),
                        target_path=disk,
                    )
                )

            # 2. Deploy bootmgr to root
            actions.append(
                ActionItem(
                    category="Deploy",
                    description=f"Deploy bootmgr to filesystem root of {windows.partition.device}",
                    target_path=f"{windows.partition.mount_point or windows.partition.device}/bootmgr",
                )
            )

            # 3. Deploy PCAT supporting assets
            actions.append(
                ActionItem(
                    category="Deploy",
                    description="Deploy PCAT supporting boot assets (boot.sdi, memtest.exe) to \\Boot",
                    target_path=f"{windows.partition.mount_point or windows.partition.device}/Boot/",
                )
            )

            # 4. Deploy PCAT BCD
            actions.append(
                ActionItem(
                    category="BCD",
                    description="Deploy and configure PCAT BCD registry hive",
                    target_path=f"{windows.partition.mount_point or windows.partition.device}/Boot/BCD",
                )
            )

        return RecoveryPlan(
            windows_target=windows,
            esp_target=esp,
            boot_mode=boot_mode,
            actions=actions,
            backup_esp=backup_esp,
            install_fallback_bootx64=install_fallback,
            force_fallback=force_fallback,
            update_nvram=update_nvram,
            set_first=set_first,
            dry_run=dry_run,
            backup_dir=backup_dir,
            fix_mbr=fix_mbr,
            force_mbr=force_mbr,
        )

    def execute_recovery(
        self,
        plan: RecoveryPlan,
        win_root: Path,
        esp_root: Optional[Path] = None,
    ) -> RecoveryResult:
        """Executes the recovery plan."""
        messages: List[str] = []
        errors: List[str] = []
        backup_path_str: Optional[str] = None
        checks: List[VerificationCheck] = []

        if plan.dry_run:
            messages.append("Dry-run mode active. No disk modifications were executed.")
            return RecoveryResult(
                success=True,
                plan=plan,
                messages=messages,
                errors=[],
                backup_dir=None,
                verification_checks=[],
            )

        try:
            if plan.boot_mode == BootMode.UEFI:
                if not esp_root or not esp_root.exists():
                    return RecoveryResult(
                        success=False,
                        plan=plan,
                        messages=[],
                        errors=["ESP root path does not exist or is not mounted."],
                    )

                target_ms_boot = esp_root / "EFI" / "Microsoft" / "Boot"

                # Step 0: ESP free-space preflight — never start a partial deploy on a full filesystem
                try:
                    needed = self.deployer.estimate_uefi_source_size(win_root) + 16 * 1024 * 1024
                    free_bytes = shutil.disk_usage(esp_root).free
                    if free_bytes < needed:
                        errors.append(
                            f"Not enough space on ESP {esp_root}: need ~{needed // (1024 * 1024)} MiB, "
                            f"only {free_bytes // (1024 * 1024)} MiB free. Aborting before modifying the ESP."
                        )
                        raise _EarlyExit
                except OSError as ex:
                    errors.append(f"Unable to check free space on ESP {esp_root}: {ex}")
                    raise _EarlyExit

                # Step 1: Backup existing boot directory (abort if requested but impossible)
                if plan.backup_esp and target_ms_boot.parent.exists():
                    backup_parent = Path(plan.backup_dir) if plan.backup_dir else None
                    backed_up = self.deployer.backup_existing_boot_dir(
                        target_ms_boot.parent, backup_parent=backup_parent
                    )
                    if backed_up:
                        backup_path_str = str(backed_up)
                        messages.append(f"Saved pre-flight backup to {backup_path_str}")
                    else:
                        errors.append(
                            "Backup of the existing EFI/Microsoft directory failed; aborting before "
                            "making any changes. Re-run with --no-backup to skip the backup step."
                        )
                        raise _EarlyExit

                # Step 2: Deploy UEFI boot assets
                deploy_ok, actions, deploy_errs = self.deployer.deploy_uefi_boot_assets(
                    win_root=win_root,
                    esp_root=esp_root,
                    install_fallback=plan.install_fallback_bootx64,
                    force_fallback=plan.force_fallback,
                    dry_run=False,
                )
                messages.extend(actions)
                errors.extend(deploy_errs)

                # Step 3: Deploy and configure BCD hive
                target_bcd = target_ms_boot / "BCD"
                src_template = None
                # Resolve config directory case-insensitively
                curr: Optional[Path] = win_root
                for part in ["Windows", "System32", "config"]:
                    curr = self.deployer._find_dir_case_insensitive(curr, part) if curr else None
                if curr:
                    found = self.deployer._find_file_case_insensitive(curr, "BCD-Template")
                    if found and found.exists():
                        src_template = found

                bcd_ok = self.bcd.deploy_bcd(
                    target_path=target_bcd,
                    source_template=src_template if (src_template and src_template.exists()) else None,
                    boot_mode=BootMode.UEFI,
                    windows_partition=plan.windows_target.partition,
                    esp_partition=plan.esp_target,
                    description=plan.windows_target.product_name or "Windows",
                )

                if bcd_ok:
                    messages.append(f"BCD hive successfully created at {target_bcd}")
                else:
                    detail = getattr(self.bcd, "last_error", None)
                    errors.append(
                        f"Failed to generate valid BCD hive at {target_bcd}"
                        + (f": {detail}" if detail else "")
                    )

                # Step 4: NVRAM registration
                if plan.update_nvram and plan.esp_target:
                    nvram_ok, nvram_acts, nvram_errs = self.nvram.create_or_update_windows_entry(
                        esp_partition=plan.esp_target,
                        set_first=plan.set_first,
                        dry_run=False,
                    )
                    messages.extend(nvram_acts)
                    if not nvram_ok:
                        # NVRAM failure is non-fatal: the fallback loader can still boot Windows.
                        # Surface it loudly as a warning, but do not fail the recovery.
                        warning_note = "WARNING: NVRAM update failed; fallback loader will handle boot if NVRAM is inaccessible."
                        if nvram_errs:
                            warning_note += " Details: " + "; ".join(nvram_errs)
                        messages.append(warning_note)

                # Step 5: Post-recovery verification
                checks = self.verify_uefi_recovery(
                    esp_root,
                    plan.install_fallback_bootx64,
                    esp_partition=plan.esp_target,
                    windows_partition=plan.windows_target.partition,
                )
            else:
                disk = plan.windows_target.partition.disk
                is_mbr_disk = plan.windows_target.partition.pttype == "dos"

                # Step 1: Repair the MBR boot code first — an MBR failure aborts
                # before any other on-disk changes are made (same policy as the
                # UEFI pre-flight backup).
                if is_mbr_disk and getattr(plan, "fix_mbr", True):
                    mbr_ok, mbr_acts, mbr_errs = self.mbr.install(
                        disk=disk,
                        pttype=plan.windows_target.partition.pttype,
                        force=plan.force_mbr,
                        backup=plan.backup_esp,
                        backup_dir=plan.backup_dir,
                    )
                    messages.extend(mbr_acts)
                    if not mbr_ok:
                        errors.extend(mbr_errs)
                        raise _EarlyExit

                # Step 2: Set bootable/active flag on MBR if needed
                if is_mbr_disk and not plan.windows_target.partition.is_boot_flag:
                    pnum = plan.windows_target.partition.part_num
                    cmd = ["parted", "-s", disk, "set", str(pnum), "boot", "on"]
                    ret, out, err = self.deployer._run_cmd(cmd)
                    if ret == 0:
                        messages.append(f"Set active boot flag on {plan.windows_target.partition.device}")
                    else:
                        errors.append(f"Failed to set active flag via parted: {err}")

                # Step 2: Deploy bootmgr and PCAT supporting assets
                deploy_ok, actions, deploy_errs = self.deployer.deploy_legacy_boot_assets(
                    win_root=win_root,
                    boot_root=esp_root or win_root,
                    dry_run=False,
                )
                messages.extend(actions)
                errors.extend(deploy_errs)

                # Step 3: Deploy and configure PCAT BCD
                target_bcd = (esp_root or win_root) / "Boot" / "BCD"
                bcd_ok = self.bcd.deploy_bcd(
                    target_path=target_bcd,
                    boot_mode=BootMode.BIOS,
                    windows_partition=plan.windows_target.partition,
                )
                if bcd_ok:
                    messages.append(f"Legacy BCD hive created at {target_bcd}")
                else:
                    detail = getattr(self.bcd, "last_error", None)
                    errors.append(
                        f"Failed to generate legacy BCD hive at {target_bcd}"
                        + (f": {detail}" if detail else "")
                    )

                # Step 4: Verification checks
                checks = self.verify_legacy_recovery(esp_root or win_root, plan.windows_target.partition)
        except _EarlyExit:
            # Preflight aborted before touching the ESP; errors already recorded.
            pass
        except PermissionError as pe:
            errors.append(f"Permission denied during recovery operations: {pe}. Root/sudo privileges required.")
        except Exception as ex:
            errors.append(f"Unexpected recovery error: {ex}")

        # Flush written pages to disk so a reset right after recovery cannot lose the bootloader
        try:
            os.sync()
        except Exception:
            pass

        # Success is determined by critical files passing verification
        critical_passed = all(c.passed for c in checks if c.severity == "ERROR")
        success = critical_passed and len(errors) == 0

        return RecoveryResult(
            success=success,
            plan=plan,
            messages=messages,
            errors=errors,
            backup_dir=backup_path_str,
            verification_checks=checks,
        )

    @staticmethod
    def _pe_image_ok(path: Path) -> bool:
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
        self,
        esp_root: Path,
        check_fallback: bool = True,
        esp_partition: Optional[PartitionInfo] = None,
        windows_partition: Optional[PartitionInfo] = None,
    ) -> List[VerificationCheck]:
        """Runs post-recovery integrity checks on the ESP."""
        checks: List[VerificationCheck] = []

        bootmgfw = esp_root / "EFI" / "Microsoft" / "Boot" / "bootmgfw.efi"
        if bootmgfw.exists() and bootmgfw.stat().st_size > 0 and self._pe_image_ok(bootmgfw):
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
        bcd_info = self.bcd.inspect_bcd(bcd_file)
        bcd_problems = []
        if not bcd_info["valid_hive"]:
            bcd_problems.append("not a valid registry hive")
        for part, label in ((esp_partition, "ESP"), (windows_partition, "Windows partition")):
            if not (part and part.part_uuid):
                continue
            guid_state = self.bcd.bcd_contains_guid(bcd_file, part.part_uuid)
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
        self,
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
        bcd_info = self.bcd.inspect_bcd(bcd_file)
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
        if windows_partition and windows_partition.pttype == "dos":
            disk = getattr(windows_partition, "disk", None)
            if disk:
                try:
                    with open(disk, "rb", buffering=0) as fh:
                        sector = fh.read(512)
                    if len(sector) != 512:
                        raise OSError("short read")
                    if sector[SIGNATURE_OFFSET:SIGNATURE_OFFSET + 2] != MBR_SIGNATURE:
                        checks.append(
                            VerificationCheck(
                                name="MBR Boot Code",
                                passed=False,
                                details=f"MBR boot signature (0x55AA) missing on {disk}",
                                severity="ERROR",
                            )
                        )
                    elif all(b == 0 for b in sector[:0x1B8]):
                        checks.append(
                            VerificationCheck(
                                name="MBR Boot Code",
                                passed=False,
                                details=f"MBR boot code on {disk} is blank; disk cannot boot",
                                severity="ERROR",
                            )
                        )
                    elif classify_mbr(sector) == "foreign":
                        checks.append(
                            VerificationCheck(
                                name="MBR Boot Code",
                                passed=True,
                                details=f"Third-party MBR boot code present on {disk} (e.g. GRUB); Windows boots via that chainloader",
                                severity="WARNING",
                            )
                        )
                    else:
                        checks.append(
                            VerificationCheck(
                                name="MBR Boot Code",
                                passed=True,
                                details=f"MBR boot code present on {disk}",
                                severity="INFO",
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
            checks.append(
                VerificationCheck(
                    name="MBR Active Boot Flag",
                    passed=windows_partition.is_boot_flag,
                    details=f"Partition {windows_partition.device} has boot flag active"
                    if windows_partition.is_boot_flag
                    else f"Partition {windows_partition.device} missing boot flag; required by legacy BIOS MBR",
                    severity="WARNING" if not windows_partition.is_boot_flag else "INFO",
                )
            )

        return checks
