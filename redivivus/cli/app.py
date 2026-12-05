"""Argument parsing and entry point for the redivivus CLI."""

import argparse
from typing import List, Optional

from redivivus import __version__
from redivivus.cli.recover import cmd_recover
from redivivus.cli.scan import cmd_diagnose, cmd_scan


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="redivivus",
        description="Redivivus: Universal Windows Bootloader Recovery Tool from Linux without WinPE.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    # scan
    p_scan = subparsers.add_parser("scan", help="Scan storage devices for Windows and ESP partitions")
    p_scan.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    p_scan.add_argument("--no-probe", action="store_true", help="Skip probing unmounted partitions")

    # diagnose
    p_diag = subparsers.add_parser("diagnose", help="Diagnose Windows bootability and firmware health")

    # recover
    p_rec = subparsers.add_parser("recover", help="Recover and rebuild Windows bootloader")
    p_rec.add_argument("--win", type=str, help="Target Windows partition device (e.g. /dev/nvme0n1p2)")
    p_rec.add_argument("--esp", type=str, help="Target EFI System Partition (e.g. /dev/nvme0n1p1)")
    p_rec.add_argument("--mode", choices=["AUTO", "UEFI", "BIOS"], default="AUTO", help="Boot mode")
    p_rec.add_argument("--dry-run", action="store_true", help="Preview plan without modifying disk")
    p_rec.add_argument("--no-fallback", action="store_true", help="Skip deploying fallback bootx64.efi")
    p_rec.add_argument("--force-fallback", action="store_true", help="Force overwrite of existing non-Windows fallback bootloader (e.g. GRUB/shim)")
    p_rec.add_argument("--no-mbr", action="store_true", help="Skip repairing the MBR boot code and the active boot flag in BIOS mode")
    p_rec.add_argument("--force-mbr", action="store_true", help="Overwrite a third-party MBR boot code (e.g. GRUB) with the Windows-compatible one")
    p_rec.add_argument("--force-boot-flag", action="store_true", help="Move the active/MBR boot flag to the Windows partition even when another boot chain (e.g. GRUB) is active")
    p_rec.add_argument("--rebuild-bcd", action="store_true", help="Regenerate the boot configuration data instead of keeping an existing BCD that already targets this Windows install")
    p_rec.add_argument("--force-esp", action="store_true", help="Accept a FAT partition that lacks the EFI System Partition type GUID as the --esp target")
    p_rec.add_argument("--no-nvram", action="store_true", help="Skip modifying UEFI NVRAM boot entries")
    p_rec.add_argument("--set-first", action="store_true", help="Prioritize Windows in UEFI NVRAM boot order (default: False to preserve GRUB)")
    p_rec.add_argument("--no-backup", action="store_true", help="Skip creating safety pre-flight backup")
    p_rec.add_argument("--backup-dir", type=str, default=None, help="Directory for pre-flight backups (default: /var/backups/redivivus for root, else per-user temp dir)")
    p_rec.add_argument("-y", "--yes", action="store_true", help="Auto-confirm prompts and elevate automatically with sudo when root privileges are required")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return 0

    if args.command == "scan":
        return cmd_scan(args)
    elif args.command == "diagnose":
        return cmd_diagnose(args)
    elif args.command == "recover":
        return cmd_recover(args)

    return 0
