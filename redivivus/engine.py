"""
Core orchestrator: generates recovery plans, coordinates safety backups,
deploys boot assets, patches BCD, updates NVRAM, and verifies recovery integrity.
"""

import os
import shutil
import time
from pathlib import Path
from typing import List, Optional, Tuple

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
from redivivus.mbr import MbrRepairer, active_primary_entries, assess_mbr
from redivivus.verify import verify_legacy_recovery, verify_uefi_recovery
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
        force_boot_flag: bool = False,
        rebuild_bcd: bool = False,
        nvram_entries: Optional[List] = None,
        current_boot_order: Optional[List[str]] = None,
    ) -> RecoveryPlan:
        """Constructs an atomic, step-by-step recovery plan."""
        actions: List[ActionItem] = []

        if boot_mode == BootMode.UEFI:
            if not esp:
                raise ValueError("An EFI System Partition (ESP) is required for UEFI recovery.")

            # 1. Backup action
            if backup_esp:
                dest = Path(backup_dir) if backup_dir else BootDeployer.default_backup_parent()
                actions.append(
                    ActionItem(
                        category="Backup",
                        description=f"Back up the existing EFI/Microsoft directory from {esp.device} to {dest} before any change",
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
                    description=(
                        f"Keep the existing Windows BCD registry hive when it is valid and already "
                        f"targets the OS on {windows.partition.device}; otherwise deploy and configure "
                        f"a new one (--rebuild-bcd always regenerates)"
                    ),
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
                # Describe the action the engine will actually take: an existing
                # entry matched to this ESP is revived, not re-created.
                existing_entry = NvramManager().find_windows_entry(
                    nvram_entries or [], part_uuid=esp.part_uuid
                ) if nvram_entries is not None else None
                if existing_entry is not None:
                    state = "active" if existing_entry.active else "inactive"
                    planned = NvramManager.planned_commands(
                        existing_entry, current_boot_order or [], set_first, []
                    )
                    commands = [" ".join(c) for c in planned]
                    nvram_desc = (
                        f"Reuse existing NVRAM entry Boot{existing_entry.boot_num} "
                        f"({existing_entry.label}, {state}) for this ESP"
                    )
                    if not existing_entry.active:
                        nvram_desc += "; re-activate it"
                    if set_first and (not current_boot_order or current_boot_order[0] != existing_entry.boot_num):
                        nvram_desc += "; move it to the front of the boot order"
                    if not commands:
                        nvram_desc += "; already active with the boot order requested, nothing to change"
                    nvram_cmd = "; ".join(commands) if commands else None
                else:
                    create_cmd = [
                        "efibootmgr", "-c", "-d", esp.disk, "-p", str(esp.part_num),
                        "-L", NvramManager.DEFAULT_LABEL, "-l", NvramManager.DEFAULT_LOADER_PATH,
                    ]
                    nvram_desc = (
                        f"Create a new 'Windows Boot Manager' NVRAM entry for {esp.disk} part {esp.part_num}"
                        + (", moving it to the front of the boot order (--set-first)" if set_first else
                           " without changing the existing boot order")
                    )
                    if set_first:
                        nvram_desc += "; the current boot order stays intact"
                    nvram_cmd = " ".join(create_cmd)
                actions.append(
                    ActionItem(
                        category="NVRAM",
                        description=nvram_desc,
                        command=nvram_cmd,
                    )
                )

        else:
            if windows.partition.pttype != "dos":
                actions.append(
                    ActionItem(
                        category="Warning",
                        description=(
                            f"Legacy BIOS recovery cannot make this machine boot: "
                            f"{windows.partition.disk} is a GPT disk and the firmware boots Windows "
                            f"through UEFI, so the MBR is unused. Use --mode UEFI for an effective repair."
                        ),
                        target_path=windows.partition.disk,
                    )
                )

            # 0. Back up the legacy boot chain before anything is written.
            if backup_esp:
                dest = Path(backup_dir) if backup_dir else BootDeployer.default_backup_parent()
                actions.append(
                    ActionItem(
                        category="Backup",
                        description=f"Back up the existing boot chain (\\Boot and bootmgr) from {windows.partition.device} to {dest} before any change",
                        target_path=f"{windows.partition.mount_point or windows.partition.device}/Boot",
                    )
                )

            # 1. Make the firmware chain reach the Windows partition (BIOS/MBR disks only).
            # The loader chainloads whichever primary entry carries the active flag, so the
            # Windows partition is marked active before any code is written.
            if windows.partition.pttype == "dos" and fix_mbr:
                if windows.partition.part_num <= 4:
                    actions.append(
                        ActionItem(
                            category="MBR",
                            description=(
                                f"Repair the MBR boot code on {windows.partition.disk} when the disk "
                                f"cannot boot (missing 0x55AA signature or blank code): the Windows "
                                f"partition {windows.partition.part_num} is marked active first, then "
                                f"the loader is written and verified. Third-party boot code is "
                                f"preserved unless --force-mbr, and its active flag is left alone "
                                f"unless --force-boot-flag."
                            ),
                            target_path=windows.partition.disk,
                        )
                    )
                else:
                    actions.append(
                        ActionItem(
                            category="MBR",
                            description=(
                                f"Skipped: {windows.partition.device} is a logical partition (number "
                                f"{windows.partition.part_num}); MBR boot code can only chainload a "
                                f"primary partition (1-4)."
                            ),
                            target_path=windows.partition.disk,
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
                    description=(
                        "Keep the existing PCAT BCD registry hive when it is valid and already "
                        "references this installation; otherwise deploy and configure a new one "
                        "(--rebuild-bcd always regenerates)"
                    ),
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
            force_boot_flag=force_boot_flag,
            rebuild_bcd=rebuild_bcd,
        )

    def _backup_legacy_boot_chain(
        self,
        boot_root: Path,
        backup_dir: Optional[str],
        messages: List[str],
    ) -> Tuple[bool, Optional[str]]:
        """Copy the existing \\Boot directory and bootmgr into a backup outside the partition.

        Returns (ok, backup path); ok is False when a backup was required but failed.
        """
        boot_dir = boot_root / "Boot"
        bootmgr = boot_root / "bootmgr"
        if not boot_dir.exists() and not bootmgr.exists():
            return True, None
        if backup_dir:
            parent = Path(backup_dir)
            try:
                parent.mkdir(parents=True, exist_ok=True)
            except OSError:
                return False, None
        else:
            parent = self.deployer.default_backup_parent()

        if boot_dir.exists():
            backed_up = self.deployer.backup_existing_boot_dir(boot_dir, backup_parent=parent)
            if not backed_up:
                return False, None
            if bootmgr.exists():
                try:
                    shutil.copy2(bootmgr, backed_up / "bootmgr")
                except (IOError, OSError, PermissionError):
                    return False, None
            messages.append(f"Saved pre-flight backup of the legacy boot chain to {backed_up}")
            return True, str(backed_up)

        # No \Boot directory: preserve the old loader on its own.
        timestamp = time.strftime("%Y%m%d_%H%M%S")
        target = parent / f"bootmgr-backup_{timestamp}"
        suffix = 1
        while target.exists():
            target = parent / f"bootmgr-backup_{timestamp}_{suffix}"
            suffix += 1
        try:
            shutil.copy2(bootmgr, target)
        except (IOError, OSError, PermissionError):
            return False, None
        messages.append(f"Saved pre-flight backup of {bootmgr} to {target}")
        return True, str(target)

    def _reusable_bcd_reason(
        self,
        bcd_path: Path,
        windows_partition,
        esp_partition=None,
    ) -> Optional[str]:
        """Reason to keep an existing BCD, or None when it has to be regenerated.

        A hive is kept only when it validates, carries Boot Manager entries, and its
        device elements already reference the partitions this recovery targets; a
        valid-but-pointing-elsewhere hive is rebuilt, not preserved.
        """
        bcd_path = Path(bcd_path)
        if not bcd_path.exists():
            return None
        info = self.bcd.inspect_bcd(bcd_path)
        if not info["valid_hive"]:
            return None
        if not info["has_bootmgr_guid"]:
            return None
        for part in (windows_partition, esp_partition):
            if part is None:
                continue
            if self.bcd.references_partition(bcd_path, part) is False:
                return None
        return "valid hive referencing this Windows installation"

    def _deploy_bcd_step(
        self,
        plan: RecoveryPlan,
        target_bcd: Path,
        boot_mode: BootMode,
        messages: List[str],
        errors: List[str],
        src_template=None,
        esp_root=None,
    ) -> None:
        """Keep a usable BCD hive, otherwise deploy and configure a new one."""
        if not getattr(plan, "rebuild_bcd", False):
            keep_reason = self._reusable_bcd_reason(
                target_bcd, plan.windows_target.partition, plan.esp_target
            )
            if keep_reason:
                messages.append(f"Existing BCD at {target_bcd} retained ({keep_reason}); pass --rebuild-bcd to regenerate it")
                return

        bcd_ok = self.bcd.deploy_bcd(
            target_path=target_bcd,
            source_template=src_template if (src_template and src_template.exists()) else None,
            boot_mode=boot_mode,
            windows_partition=plan.windows_target.partition,
            esp_partition=plan.esp_target,
            description=plan.windows_target.product_name or "Windows",
        )
        if bcd_ok:
            label = "BCD" if boot_mode == BootMode.UEFI else "legacy PCAT BCD"
            messages.append(f"{label} hive created at {target_bcd}")
        else:
            detail = getattr(self.bcd, "last_error", None)
            errors.append(
                f"Failed to generate {'BCD' if boot_mode == BootMode.UEFI else 'legacy BCD'} hive at {target_bcd}"
                + (f": {detail}" if detail else "")
            )

    def _set_active_flag(self, disk: str, part_num: int) -> Tuple[bool, str, str]:
        """Mark one primary partition active and confirm the disk now reflects that."""
        cmd = ["parted", "-s", disk, "set", str(part_num), "boot", "on"]
        ret, out, err = self.deployer._run_cmd(cmd)
        if ret != 0:
            detail = (err or out or "").strip() or f"exit code {ret}"
            return False, "", f"Failed to set the active boot flag on partition {part_num} of {disk}: {detail}"
        try:
            sector = self.mbr.read_sector(disk)
        except OSError as ex:
            return False, "", f"Could not re-read the MBR of {disk} after setting the active flag: {ex}"
        if active_primary_entries(sector) != [part_num]:
            return False, "", (
                f"Partition {part_num} of {disk} did not become the only active partition "
                f"(active: {active_primary_entries(sector)}); refusing to write a loader that "
                f"would chainload the wrong partition"
            )
        return True, f"Set the active boot flag on partition {part_num} of {disk}", ""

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

                self._deploy_bcd_step(
                    plan, target_bcd, BootMode.UEFI, messages, errors, src_template=src_template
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
                checks = verify_uefi_recovery(
                    self.bcd,
                    esp_root,
                    plan.install_fallback_bootx64,
                    esp_partition=plan.esp_target,
                    windows_partition=plan.windows_target.partition,
                )
            else:
                disk = plan.windows_target.partition.disk
                is_mbr_disk = plan.windows_target.partition.pttype == "dos"
                win_part_num = plan.windows_target.partition.part_num
                boot_root = esp_root or win_root

                # Step 1: Back up the legacy boot chain (\Boot and bootmgr) before the
                # first write to the partition, matching the UEFI pre-flight backup.
                if plan.backup_esp:
                    backup_ok, legacy_backup = self._backup_legacy_boot_chain(boot_root, plan.backup_dir, messages)
                    if not backup_ok:
                        errors.append(
                            "Backup of the existing legacy boot files failed; aborting before making "
                            "any changes. Re-run with --no-backup to skip the backup step."
                        )
                        raise _EarlyExit
                    if legacy_backup:
                        backup_path_str = legacy_backup

                # Step 2: repair the MBR boot code. A failure aborts before any other
                # on-disk change (same policy as the UEFI pre-flight backup).
                if is_mbr_disk and getattr(plan, "fix_mbr", True):
                    if win_part_num > 4:
                        messages.append(
                            f"Skipping MBR repair: {plan.windows_target.partition.device} is a logical "
                            f"partition (number {win_part_num}); MBR boot code can only chainload a "
                            f"primary partition (1-4)."
                        )
                    else:
                        try:
                            sector = self.mbr.read_sector(disk)
                        except OSError as ex:
                            errors.append(f"Cannot read the MBR of {disk}: {ex}")
                            raise _EarlyExit

                        state = assess_mbr(sector, force=plan.force_mbr)
                        if not state.needs_code_repair:
                            messages.append(state.skip_reason or "MBR boot code does not need repair")
                            plan.windows_target.partition.is_boot_flag = (
                                win_part_num in active_primary_entries(sector)
                            )
                            # The active flag is only repaired when the disk belongs to our
                            # loader (which cannot boot Windows without it) or when the user
                            # asked for it: a third-party loader may not use the flag at all,
                            # and taking it would hijack that boot chain.
                            owns_disk = state.classification == "redivivus"
                            if (owns_disk or plan.force_boot_flag) and active_primary_entries(sector) != [win_part_num]:
                                flag_ok, flag_msg, flag_err = self._set_active_flag(disk, win_part_num)
                                if not flag_ok:
                                    errors.append(flag_err)
                                    if owns_disk:
                                        raise _EarlyExit
                                else:
                                    messages.append(flag_msg)
                                    plan.windows_target.partition.is_boot_flag = True
                        else:
                            # 1a. Back up the sector before touching the disk.
                            if plan.backup_esp:
                                backup_path = self.mbr.backup_sector(disk, plan.backup_dir)
                                if backup_path is None:
                                    errors.append(
                                        f"Could not back up the current MBR of {disk}; aborting before "
                                        f"making any changes. Re-run with --no-backup to skip the backup step."
                                    )
                                    raise _EarlyExit
                                messages.append(f"Backup of current MBR saved to {backup_path}")
                                backup_path_str = str(backup_path)

                            # 1b. Mark the Windows partition active before the loader is
                            # written: the loader chainloads whichever primary entry carries
                            # the 0x80 flag, and the partition table is spliced into the
                            # sector that gets written.
                            if active_primary_entries(sector) != [win_part_num]:
                                flag_ok, flag_msg, flag_err = self._set_active_flag(disk, win_part_num)
                                if not flag_ok:
                                    errors.append(flag_err)
                                    raise _EarlyExit
                                messages.append(flag_msg)

                            # 1c. Write the loader and verify the result.
                            mbr_ok, mbr_acts, mbr_errs = self.mbr.install(
                                disk=disk,
                                pttype=plan.windows_target.partition.pttype,
                                force=plan.force_mbr,
                                backup=False,
                                expected_active=win_part_num,
                            )
                            messages.extend(mbr_acts)
                            if not mbr_ok:
                                errors.extend(mbr_errs)
                                raise _EarlyExit
                            # install() verified the loader chainloads exactly this partition
                            plan.windows_target.partition.is_boot_flag = True

                # Step 3: Deploy bootmgr and PCAT supporting assets
                deploy_ok, actions, deploy_errs = self.deployer.deploy_legacy_boot_assets(
                    win_root=win_root,
                    boot_root=boot_root,
                    dry_run=False,
                )
                messages.extend(actions)
                errors.extend(deploy_errs)

                # Step 4: Deploy and configure PCAT BCD
                target_bcd = boot_root / "Boot" / "BCD"
                self._deploy_bcd_step(plan, target_bcd, BootMode.BIOS, messages, errors)

                # Step 5: Verification checks
                checks = verify_legacy_recovery(self.bcd, boot_root, plan.windows_target.partition)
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
