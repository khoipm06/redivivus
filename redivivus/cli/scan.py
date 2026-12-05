"""`redivivus scan` and `redivivus diagnose` commands."""

import argparse
import json
import shutil
from typing import List

from redivivus import __version__
from redivivus.cli.tables import format_cli_table, get_terminal_table_width
from redivivus.colors import (
    bold,
    bold_cyan,
    bold_green,
    bold_red,
    bold_yellow,
    cyan,
    dim,
    yellow,
)
from redivivus.scanner import SystemScanner

def cmd_scan(args: argparse.Namespace) -> int:
    """Executes system and partition scan."""
    scanner = SystemScanner()
    report = scanner.run_full_scan(probe_unmounted=not args.no_probe)

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
        return 0

    table_width = get_terminal_table_width()
    banner = "=" * table_width

    print(bold_cyan(f"\n{banner}"))
    print(bold_cyan(f"  Redivivus Hardware & Boot Diagnostic Report (v{__version__})"))
    print(bold_cyan(f"{banner}\n"))
    print(f"  {bold('• Firmware Environment')} : {cyan('UEFI') if report.firmware_uefi else yellow('BIOS / Legacy')}")
    print(f"  {bold('• Detected Boot Mode')}   : {cyan(report.system_boot_mode.value)}")
    print(f"  {bold('• Total Partitions')}     : {len(report.partitions)}\n")

    # 1. Windows Installations Table
    print(bold_cyan("[ 1. Detected Windows Installations ]"))
    if report.windows_installations:
        win_headers = ["Device", "Product", "UEFI", "Legacy", "BCD-Template", "Mount"]
        win_aligns = ["left", "left", "center", "center", "center", "left"]
        win_rows = []
        for win in report.windows_installations:
            win_rows.append([
                win.partition.device,
                win.product_name or "Windows (NT)",
                "Yes" if win.is_uefi_compatible() else "No",
                "Yes" if win.is_legacy_compatible() else "No",
                "Found" if win.has_bcd_template else "Missing",
                win.partition.mount_point or "Unmounted",
            ])
        print(format_cli_table(win_headers, win_rows, win_aligns, target_width=table_width))
    else:
        print(dim("  (No Windows installations detected on accessible block devices.)"))
    print()

    # 2. EFI System Partitions (ESP)
    print(bold_cyan("[ 2. Detected EFI System Partitions (ESP) ]"))
    if report.esp_partitions:
        esp_headers = ["Device", "Disk", "Part #", "FSType", "Label", "Size", "Mount"]
        esp_aligns = ["left", "left", "center", "center", "left", "right", "left"]
        esp_rows = []
        for esp in report.esp_partitions:
            esp_rows.append([
                esp.device,
                esp.disk,
                str(esp.part_num),
                esp.fstype,
                esp.label or "(None)",
                esp.size_human or f"{esp.size_bytes}B",
                esp.mount_point or "Unmounted",
            ])
        print(format_cli_table(esp_headers, esp_rows, esp_aligns, target_width=table_width))
    else:
        print(dim("  (No EFI System Partitions (FAT32/ESP) found.)"))
    print()

    # 3. UEFI NVRAM Boot Entries
    if report.firmware_uefi:
        print(bold_cyan("[ 3. UEFI NVRAM Boot Entries ]"))
        if report.nvram_entries:
            nvram_headers = ["Boot #", "Active", "Label", "File Path", "Is Windows"]
            nvram_aligns = ["left", "center", "left", "left", "center"]
            nvram_rows = []
            for entry in report.nvram_entries:
                nvram_rows.append([
                    f"Boot{entry.boot_num}",
                    "*" if entry.active else "No",
                    entry.label,
                    entry.file_path or "(N/A)",
                    "Yes" if entry.is_windows_manager() else "No",
                ])
            print(format_cli_table(nvram_headers, nvram_rows, nvram_aligns, target_width=table_width))
            if report.current_boot_order:
                print(f"\n  {bold('• Boot Order')}: {cyan(' -> '.join(report.current_boot_order))}")
        else:
            print(dim("  (No NVRAM entries reported or efibootmgr not accessible.)"))
        print()

    return 0
def cmd_diagnose(args: argparse.Namespace) -> int:
    """Performs an in-depth diagnosis of Windows bootability."""
    scanner = SystemScanner()
    report = scanner.run_full_scan(probe_unmounted=True)

    table_width = get_terminal_table_width()
    banner = "=" * table_width

    print(bold_cyan(f"\n{banner}"))
    print(bold_cyan("  Redivivus Bootability Diagnosis"))
    print(bold_cyan(f"{banner}\n"))

    issues: List[str] = []
    warnings: List[str] = []
    recommendations: List[str] = []

    print(f"  {bold('• Firmware Environment')} : {cyan('UEFI') if report.firmware_uefi else yellow('BIOS / Legacy')}")
    print(f"  {bold('• Detected Boot Mode')}   : {cyan(report.system_boot_mode.value)}")
    print(f"  {bold('• Windows Installations')}: {len(report.windows_installations)}")
    print(f"  {bold('• EFI System Partitions')}: {len(report.esp_partitions)}")
    if report.firmware_uefi:
        print(f"  {bold('• NVRAM Boot Entries')}  : {len(report.nvram_entries)}")
    print()

    for win in report.windows_installations:
        state = "bootable" if win.is_uefi_compatible() else "no UEFI boot files"
        print(
            f"  {bold('•')} {win.partition.device}: {win.product_name or 'Windows (NT)'} "
            f"({state}, BCD-Template {'found' if win.has_bcd_template else 'missing'})"
        )
    if report.windows_installations:
        print()

    if not report.windows_installations:
        issues.append("Fatal: No Windows installation was detected on any storage device.")
        recommendations.append("Ensure your Windows drive is attached and unlocked (e.g. BitLocker/cryptsetup if encrypted).")

    if report.firmware_uefi:
        if not report.esp_partitions:
            issues.append("Critical: System is booted in UEFI mode, but no FAT32 EFI System Partition (ESP) exists.")
            recommendations.append("Create or designate an ESP partition formatted with FAT32 (type c12a7328-f81f-11d2-ba4b-00a0c93ec93b).")

        has_win_nvram = any(n.is_windows_manager() for n in report.nvram_entries)
        if not has_win_nvram:
            warnings.append("Warning: No 'Windows Boot Manager' NVRAM entry found in UEFI firmware.")
            recommendations.append("Run 'redivivus recover' to register and prioritize Windows in UEFI NVRAM.")

    if not shutil.which("hivexsh"):
        warnings.append("Warning: 'hivexsh' tool is not found in PATH.")
        recommendations.append("Install 'hivex' (e.g. 'sudo dnf install hivex' or 'sudo apt install libhivex-bin') for advanced BCD editing.")

    if report.firmware_uefi and not shutil.which("efibootmgr"):
        warnings.append("Warning: 'efibootmgr' tool is not found in PATH.")
        recommendations.append("Install 'efibootmgr' to allow updating UEFI NVRAM boot entries.")

    if issues:
        print(bold_red("[ Detected Issues ]"))
        for iss in issues:
            print(f"  {bold_red('[!]')} {iss}")

    if warnings:
        print(bold_yellow("[ System Warnings ]"))
        for w in warnings:
            print(f"  {bold_yellow('[?]')} {w}")

    if recommendations:
        print(bold_yellow("\n[ Recommendations ]"))
        for rec in recommendations:
            print(f"  {bold_yellow('[*]')} {rec}")

    if not issues:
        if warnings:
            print(bold_yellow("  [~] Diagnosis completed: no fatal issues, but address the warnings above for a reliable recovery."))
        else:
            print(bold_green("  [+] Diagnosis completed: System partitions appear healthy for Windows boot recovery."))

    print()
    return 0 if not issues else 1

