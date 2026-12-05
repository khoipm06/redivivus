"""`redivivus recover` command: plan and execute Windows bootloader recovery."""

import argparse
import os
from pathlib import Path
from typing import Optional

from redivivus.cli.elevate import ensure_root_privileges, is_root
from redivivus.cli.tables import format_cli_table, get_terminal_table_width
from redivivus.colors import (
    bold,
    bold_cyan,
    bold_green,
    bold_red,
    bold_yellow,
    dim,
    green,
    yellow,
)
from redivivus.engine import RecoveryEngine
from redivivus.models import BootMode, PartitionInfo, WindowsInstallation
from redivivus.scanner import SystemScanner

def cmd_recover(args: argparse.Namespace) -> int:
    """Executes automated or customized bootloader recovery."""
    table_width = get_terminal_table_width()
    banner = "=" * table_width

    print(bold_cyan(f"\n{banner}"))
    print(bold_cyan("  Redivivus Windows Bootloader Recovery"))
    print(bold_cyan(f"{banner}\n"))

    # Root privilege check: recovery modifies boot partitions and firmware NVRAM
    if not args.dry_run and not is_root():
        if not ensure_root_privileges(args):
            return 1

    scanner = SystemScanner()
    engine = RecoveryEngine()

    # A backup directory the tool cannot write to is a failure the user must see
    # before approving the plan, not a surprise after it.
    if getattr(args, "backup_dir", None) and not args.dry_run:
        backup_target = Path(args.backup_dir)
        try:
            backup_target.mkdir(parents=True, exist_ok=True)
            probe = backup_target / ".redivivus-write-test"
            probe.touch()
            probe.unlink()
        except OSError as ex:
            print(bold_red(f"Error: backup directory '{args.backup_dir}' cannot be used: {ex}"))
            return 1

    # Dry-run must not touch the system: probing unmounted Windows partitions
    # requires mounting them (even read-only), so skip probing entirely.
    probe = not args.dry_run
    if not probe:
        print(dim("  Dry-run: skipping probe mounts of unmounted partitions."))
    report = scanner.run_full_scan(probe_unmounted=probe)

    # 1. Determine Windows target
    windows_target: Optional[WindowsInstallation] = None
    if args.win:
        for w in report.windows_installations:
            if w.partition.device == args.win:
                windows_target = w
                break
        if not windows_target:
            # A partition that exists but failed heuristic detection (e.g. damaged
            # installation) is still a valid recovery target when explicitly requested.
            cand = next((p for p in report.partitions if p.device == args.win), None)
            if cand is None:
                print(bold_red(f"Error: Specified Windows partition '{args.win}' not found or invalid."))
                return 1
            print(f"  {bold_yellow('Note:')} '{args.win}' was not auto-detected as Windows;")
            print("        proceeding because it was explicitly requested. Bootability of the")
            print("        installation could not be verified (bootmgfw/BCD may be missing).")
            windows_target = WindowsInstallation(partition=cand, product_name="Windows (user-specified)")
    else:
        if not report.windows_installations:
            hint = ""
            if args.dry_run:
                hint = " (partition probing is skipped in --dry-run; re-run without it or pass --win explicitly)"
            print(bold_red(f"Error: No Windows installations detected on this machine.{hint}"))
            return 1
        elif len(report.windows_installations) == 1:
            windows_target = report.windows_installations[0]
            print(f"  {bold('Auto-selected Windows installation')}: {windows_target.partition.device} ({windows_target.product_name})")
        else:
            print(bold_yellow("Multiple Windows installations detected. Please select via `--win <device>`:"))
            for w in report.windows_installations:
                print(f"  - {w.partition.device}: {w.product_name}")
            return 1

    # 2. Determine Boot Mode and ESP target
    boot_mode = BootMode.UEFI if (args.mode == "UEFI" or (args.mode == "AUTO" and report.firmware_uefi)) else BootMode.BIOS
    esp_target: Optional[PartitionInfo] = None

    if boot_mode == BootMode.UEFI:
        if args.esp:
            for e in report.esp_partitions:
                if e.device == args.esp:
                    esp_target = e
                    break
            if esp_target is None:
                # Honor an explicit ESP even when auto-detection missed it (unusual
                # partition flags on some firmwares), but only for a partition that
                # actually carries the EFI System Partition type GUID: a FAT partition
                # without it is a data volume, and pointing boot files at one silos
                # them where no firmware will ever look.
                cand = next((p for p in report.partitions if p.device == args.esp), None)
                if cand is not None and cand.fstype in ("vfat", "fat32", "fat16") and (
                    cand.is_esp or getattr(args, "force_esp", False)
                ):
                    if not cand.is_esp:
                        print(f"  {bold_yellow('Note:')} '{args.esp}' does not carry the EFI System Partition type GUID;")
                        print("        using it as the ESP because --force-esp was given.")
                    cand.is_esp = True
                    esp_target = cand
                else:
                    reason = "not found" if cand is None else (
                        "not a FAT/FAT32 partition" if cand.fstype not in ("vfat", "fat32", "fat16")
                        else "not an EFI System Partition (missing the "
                             f"{SystemScanner.ESP_GPT_GUID} type GUID); pass --force-esp to override"
                    )
                    print(bold_red(f"Error: Specified ESP partition '{args.esp}' {reason}."))
                    return 1
        else:
            if not report.esp_partitions:
                print(bold_red("Error: No EFI System Partition (ESP) found. Cannot proceed with UEFI recovery."))
                return 1
            # Prefer ESP on the same disk as Windows, or the first mounted ESP
            same_disk_esp = [e for e in report.esp_partitions if e.disk == windows_target.partition.disk]
            esp_target = same_disk_esp[0] if same_disk_esp else report.esp_partitions[0]
            reason = "on the same disk as Windows" if same_disk_esp else "first candidate"
            print(f"  {bold('Auto-selected ESP partition')}:        {esp_target.device} (on {esp_target.disk}, {reason})")
            others = [e.device for e in report.esp_partitions if e.device != esp_target.device]
            if others:
                print(f"  {bold('Other ESP candidates')}:              {', '.join(others)} (use --esp to select one)")

    # 3. Mount checks & preparation (only mounted if actually executing changes)
    win_mount = windows_target.partition.mount_point
    temp_mounted_win = False
    temp_mounted_esp = False

    if not win_mount and not args.dry_run:
        temp_win_dir = f"/tmp/redivivus_win_{os.getpid()}"
        os.makedirs(temp_win_dir, exist_ok=True)
        mount_opts = "rw" if boot_mode == BootMode.BIOS else "ro"
        ret, _, _ = scanner._run_cmd(["mount", "-o", mount_opts, windows_target.partition.device, temp_win_dir])
        if ret != 0:
            print(bold_red(f"Error: Cannot mount Windows partition {windows_target.partition.device}. Run with sudo."))
            return 1
        win_mount = temp_win_dir
        temp_mounted_win = True

    esp_mount = esp_target.mount_point if esp_target else None
    if esp_target and not esp_mount and not args.dry_run:
        temp_esp_dir = f"/tmp/redivivus_esp_{os.getpid()}"
        os.makedirs(temp_esp_dir, exist_ok=True)
        ret, _, _ = scanner._run_cmd(["mount", esp_target.device, temp_esp_dir])
        if ret != 0:
            print(bold_red(f"Error: Cannot mount ESP partition {esp_target.device}. Run with sudo."))
            if temp_mounted_win:
                scanner._run_cmd(["umount", win_mount])
            return 1
        esp_mount = temp_esp_dir
        temp_mounted_esp = True

    try:
        # 4. Generate Recovery Plan
        plan = engine.build_plan(
            windows=windows_target,
            esp=esp_target,
            boot_mode=boot_mode,
            install_fallback=not args.no_fallback,
            force_fallback=getattr(args, "force_fallback", False),
            update_nvram=not args.no_nvram,
            set_first=getattr(args, "set_first", False),
            backup_esp=not args.no_backup,
            dry_run=args.dry_run,
            backup_dir=getattr(args, "backup_dir", None),
            fix_mbr=not getattr(args, "no_mbr", False),
            force_mbr=getattr(args, "force_mbr", False),
            force_boot_flag=getattr(args, "force_boot_flag", False),
            rebuild_bcd=getattr(args, "rebuild_bcd", False),
            nvram_entries=report.nvram_entries,
            current_boot_order=report.current_boot_order,
        )

        print(bold_cyan("\n[ Planned Recovery Actions ]"))
        action_headers = ["Category", "Action Description", "Target / Command"]
        action_aligns = ["center", "left", "left"]
        action_rows = [
            [a.category, a.description, a.command or a.target_path or ""]
            for a in plan.actions
        ]
        print(format_cli_table(action_headers, action_rows, action_aligns, target_width=table_width))
        print()

        if args.dry_run:
            print(green("Dry-run preview complete. Exiting without making changes."))
            return 0

        if not args.yes:
            reply = input("Proceed with recovery execution? [y/N]: ").strip().lower()
            if reply not in ("y", "yes"):
                print(yellow("Recovery cancelled by user."))
                return 1

        if not win_mount:
            print(bold_red("Error: Windows partition could not be mounted. Cannot proceed."))
            return 1

        # 5. Execute recovery
        try:
            result = engine.execute_recovery(
                plan=plan,
                win_root=Path(win_mount),
                esp_root=Path(esp_mount) if esp_mount else None,
            )
        except PermissionError as pe:
            print(bold_red(f"\n[!] Permission denied during recovery: {pe}"))
            print("    Please run with root/sudo privileges.")
            return 1
        except Exception as ex:
            print(bold_red(f"\n[!] Unexpected error during recovery execution: {ex}"))
            return 1

        print(bold_cyan("\n[ Execution Results ]"))
        for msg in result.messages:
            print(f"  {bold_green('[+]')} {msg}")
        for err in result.errors:
            print(f"  {bold_red('[!] ERROR:')} {err}")

        print(bold_cyan("\n[ Integrity Verification ]"))
        check_headers = ["Check", "Status", "Details"]
        check_aligns = ["left", "center", "left"]
        check_rows = [
            [c.name, "PASS" if c.passed else f"FAIL ({c.severity})", c.details]
            for c in result.verification_checks
        ]
        print(format_cli_table(check_headers, check_rows, check_aligns, target_width=table_width))
        print()

        if result.success:
            print(bold_green("[SUCCESS] Windows bootloader restored successfully!"))
            print("You may now reboot your system into Windows.\n")
            return 0
        else:
            print(bold_red("[FAILURE] Boot recovery encountered errors. Check logs above.\n"))
            return 1

    finally:
        if temp_mounted_win:
            scanner._run_cmd(["umount", win_mount])
            try:
                os.rmdir(win_mount)
            except OSError:
                pass
        if temp_mounted_esp and esp_mount:
            scanner._run_cmd(["umount", esp_mount])
            try:
                os.rmdir(esp_mount)
            except OSError:
                pass
