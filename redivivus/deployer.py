"""
Bootloader assets deployer: transfers Windows boot files, fonts, and EFI applications
from Windows OS partition to the EFI System Partition (or active legacy partition).
"""

import os
import shutil
import tempfile
import time
from pathlib import Path
from typing import List, Optional, Tuple

from redivivus.models import BootMode, PartitionInfo, WindowsInstallation


class BootDeployer:
    """Deploys EFI and legacy boot files, fonts, and resources."""

    # bootmgfw.efi is what firmware chainloads; without it the deploy has failed.
    UEFI_CRITICAL_FILES = [
        "bootmgfw.efi",
    ]
    # Copied when present; absence only degrades optional functionality.
    UEFI_OPTIONAL_FILES = [
        "bootmgr.efi",
        "boot.sdi",
        "memtest.efi",
    ]

    LEGACY_CRITICAL_FILES = [
        "bootmgr",
        "boot.sdi",
        "memtest.exe",
    ]

    def __init__(self, run_cmd_fn=None):
        self._run_cmd = run_cmd_fn

    @staticmethod
    def _swap_dir(src: Path, target: Path) -> Optional[str]:
        """Copy src -> target by staging, swapping, and keeping the old copy until the
        new one is in place.

        Never leaves the target missing: the old directory is renamed aside only after
        the staged copy is complete, and is restored if the final rename fails.
        Returns None on success, or an error message.
        """
        staged = target.with_name(f".{target.name}.redivivus-tmp-{os.getpid()}")
        backup = target.with_name(f".{target.name}.redivivus-old-{os.getpid()}")
        try:
            for leftover in (staged, backup):
                if leftover.exists():
                    shutil.rmtree(leftover)
            shutil.copytree(src, staged)
            had_target = target.exists()
            if had_target:
                os.rename(target, backup)
            try:
                os.rename(staged, target)
            except OSError:
                if had_target:
                    # Restore the original directory so nothing is lost
                    os.rename(backup, target)
                raise
            if had_target:
                shutil.rmtree(backup)
            return None
        except Exception as ex:
            try:
                if staged.exists():
                    shutil.rmtree(staged)
            except OSError:
                pass
            return str(ex)

    @staticmethod
    def _find_dir_case_insensitive(parent: Path, name: str) -> Optional[Path]:
        name_lower = name.lower()
        try:
            for item in parent.iterdir():
                if item.is_dir() and item.name.lower() == name_lower:
                    return item
        except (PermissionError, OSError):
            pass
        return None

    @staticmethod
    def _find_file_case_insensitive(parent: Path, name: str) -> Optional[Path]:
        name_lower = name.lower()
        try:
            for item in parent.iterdir():
                if item.is_file() and item.name.lower() == name_lower:
                    return item
        except (PermissionError, OSError):
            pass
        return None

    @staticmethod
    def default_backup_parent() -> Path:
        """Pick a writable parent for backups (root: /var/backups/redivivus)."""
        candidates = []
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            candidates.append(Path("/var/backups/redivivus"))
        candidates.append(Path(tempfile.gettempdir()) / f"redivivus-backups-{os.geteuid() if hasattr(os, 'geteuid') else 'user'}")
        for cand in candidates:
            try:
                cand.mkdir(parents=True, exist_ok=True)
                return cand
            except OSError:
                continue
        return Path(tempfile.gettempdir())

    def backup_existing_boot_dir(self, target_boot_dir: Path, backup_parent: Optional[Path] = None) -> Optional[Path]:
        """Creates a timestamped backup of an existing boot directory before modification.

        Defaults to a backups directory OUTSIDE the ESP (never inside it). Refuses to
        silently reuse an existing backup directory; returns None only on failure.
        """
        if not target_boot_dir.exists():
            return None

        timestamp = time.strftime("%Y%m%d_%H%M%S")
        parent = Path(backup_parent) if backup_parent else self.default_backup_parent()
        try:
            parent.mkdir(parents=True, exist_ok=True)
        except OSError:
            return None

        backup_path = parent / f"{target_boot_dir.name}_backup_{timestamp}"
        suffix = 1
        while backup_path.exists():
            backup_path = parent / f"{target_boot_dir.name}_backup_{timestamp}_{suffix}"
            suffix += 1

        try:
            shutil.copytree(target_boot_dir, backup_path, symlinks=True)
            return backup_path
        except (IOError, OSError, PermissionError):
            return None

    @staticmethod
    def _dir_size(path: Path) -> int:
        total = 0
        for root, dirs, files in os.walk(path):
            for f in files:
                try:
                    total += (Path(root) / f).stat().st_size
                except OSError:
                    pass
        return total

    def estimate_uefi_source_size(self, win_root: Path) -> int:
        """Total bytes the UEFI deploy will copy from the Windows partition."""
        src = self.locate_windows_boot_source(win_root, BootMode.UEFI)
        if not src:
            return 0
        return self._dir_size(src)

    def locate_windows_boot_source(self, win_root: Path, boot_mode: BootMode = BootMode.UEFI) -> Optional[Path]:
        """Locates the C:\\Windows\\Boot\\EFI or C:\\Windows\\Boot\\PCAT directory."""
        win_dir = self._find_dir_case_insensitive(win_root, "Windows")
        if not win_dir:
            return None

        boot_dir = self._find_dir_case_insensitive(win_dir, "Boot")
        if not boot_dir:
            return None

        sub_folder = "EFI" if boot_mode == BootMode.UEFI else "PCAT"
        return self._find_dir_case_insensitive(boot_dir, sub_folder)

    @staticmethod
    def is_non_windows_efi_loader(file_path: Path) -> bool:
        """
        Inspects an EFI binary to detect if it is a non-Windows fallback loader (e.g. GRUB, shim, systemd-boot).
        """
        try:
            if file_path.is_dir():
                # Unreadable/odd layout holding the fallback slot: treat as non-Windows, preserve it.
                return True
            if not file_path.exists() or file_path.stat().st_size == 0:
                return False
            with open(file_path, "rb") as f:
                content = f.read()
        except Exception:
            # Fail closed: unreadable means "do not overwrite"; caller must not replace it.
            return True

        content_lower = content.lower()
        non_win_signatures = [
            b"grub",
            b"shim",
            b"systemd-boot",
            b"gnu-efi",
            b"canonical",
            b"red hat",
            b"fedora",
            b"ubuntu",
            b"debian",
            b"suse",
            b"arch linux",
            b"linux",
        ]
        for sig in non_win_signatures:
            if sig in content_lower:
                return True

        has_ms = (
            b"microsoft corporation" in content_lower
            or b"bootmgfw" in content_lower
        )
        if not has_ms:
            return True

        return False

    def deploy_uefi_boot_assets(
        self,
        win_root: Path,
        esp_root: Path,
        install_fallback: bool = True,
        force_fallback: bool = False,
        dry_run: bool = False,
    ) -> Tuple[bool, List[str], List[str]]:
        """
        Deploys UEFI boot files from Windows\\Boot\\EFI to ESP/EFI/Microsoft/Boot and ESP/EFI/Boot.
        Returns: (success, actions_taken, errors)
        """
        actions: List[str] = []
        errors: List[str] = []

        src_efi_dir = self.locate_windows_boot_source(win_root, BootMode.UEFI)
        if not src_efi_dir or not src_efi_dir.exists():
            msg = f"Could not find Windows Boot EFI source in {win_root}"
            errors.append(msg)
            return False, actions, errors

        dest_ms_boot = esp_root / "EFI" / "Microsoft" / "Boot"
        dest_fallback_boot = esp_root / "EFI" / "Boot"

        if not dry_run:
            try:
                dest_ms_boot.mkdir(parents=True, exist_ok=True)
                if install_fallback:
                    dest_fallback_boot.mkdir(parents=True, exist_ok=True)
            except (PermissionError, OSError) as pe:
                errors.append(f"Permission denied creating directories in ESP: {pe}. Root privileges required.")
                return False, actions, errors

        # 1. Copy required EFI files
        for filename in self.UEFI_CRITICAL_FILES:
            src_file = self._find_file_case_insensitive(src_efi_dir, filename)
            if not src_file:
                errors.append(f"Required Windows boot file '{filename}' not found in {src_efi_dir}")
                continue
            target_file = dest_ms_boot / filename
            actions.append(f"Copy {src_file.name} -> {target_file}")
            if not dry_run:
                try:
                    shutil.copy2(src_file, target_file)
                except Exception as ex:
                    errors.append(f"Failed to copy {src_file.name}: {ex}")

        # 1b. Copy optional EFI files (absence is not fatal)
        for filename in self.UEFI_OPTIONAL_FILES:
            src_file = self._find_file_case_insensitive(src_efi_dir, filename)
            if not src_file:
                actions.append(f"Optional file '{filename}' not present in Windows source; skipping (WinRE/WinPE and memtest only)")
                continue
            target_file = dest_ms_boot / filename
            actions.append(f"Copy {src_file.name} -> {target_file}")
            if not dry_run:
                try:
                    shutil.copy2(src_file, target_file)
                except Exception as ex:
                    errors.append(f"Failed to copy {src_file.name}: {ex}")

        # 2. Copy Fonts folder if present (atomic swap: new copy is staged before the old one is removed)
        src_fonts = self._find_dir_case_insensitive(src_efi_dir, "Fonts")
        if src_fonts and src_fonts.exists():
            target_fonts = dest_ms_boot / "Fonts"
            actions.append(f"Copy directory {src_fonts.name} -> {target_fonts}")
            if not dry_run:
                swap_err = self._swap_dir(src_fonts, target_fonts)
                if swap_err:
                    errors.append(f"Failed to copy Fonts directory: {swap_err}")

        # 3. Copy locale folders (e.g. en-US, ja-JP) containing .mui files
        try:
            for item in src_efi_dir.iterdir():
                if item.is_dir() and item.name.lower() != "fonts":
                    target_locale = dest_ms_boot / item.name
                    actions.append(f"Copy locale directory {item.name} -> {target_locale}")
                    if not dry_run:
                        swap_err = self._swap_dir(item, target_locale)
                        if swap_err:
                            errors.append(f"Failed to copy locale {item.name}: {swap_err}")
        except Exception as ex:
            errors.append(f"Error reading locales from {src_efi_dir}: {ex}")

        # 4. Install standard UEFI fallback loader (\EFI\Boot\bootx64.efi)
        if install_fallback:
            bootmgfw = self._find_file_case_insensitive(dest_ms_boot if not dry_run else src_efi_dir, "bootmgfw.efi")
            if bootmgfw and bootmgfw.exists():
                fallback_target = dest_fallback_boot / "bootx64.efi"
                should_copy = True
                if fallback_target.exists() and self.is_non_windows_efi_loader(fallback_target):
                    if not force_fallback:
                        should_copy = False
                        actions.append(
                            f"Preserved existing non-Windows fallback loader (GRUB/shim detected at {fallback_target}). Use --force-fallback to overwrite."
                        )
                    else:
                        actions.append(
                            f"Overwriting non-Windows fallback loader with Windows bootmgfw (--force-fallback specified): {fallback_target}"
                        )
                else:
                    actions.append(f"Deploy UEFI fallback loader: {bootmgfw.name} -> {fallback_target}")

                if should_copy and not dry_run:
                    try:
                        shutil.copy2(bootmgfw, fallback_target)
                    except Exception as ex:
                        errors.append(f"Failed to deploy fallback loader: {ex}")

        success = len(errors) == 0
        return success, actions, errors

    def deploy_legacy_boot_assets(
        self,
        win_root: Path,
        boot_root: Path,
        dry_run: bool = False,
    ) -> Tuple[bool, List[str], List[str]]:
        """
        Deploys legacy BIOS boot files from Windows\\Boot\\PCAT to active partition.
        Copies \\bootmgr to root and supporting files to \\Boot.
        """
        actions: List[str] = []
        errors: List[str] = []

        src_pcat_dir = self.locate_windows_boot_source(win_root, BootMode.BIOS)
        if not src_pcat_dir or not src_pcat_dir.exists():
            msg = f"Could not find Windows Boot PCAT source in {win_root}"
            errors.append(msg)
            return False, actions, errors

        dest_boot_dir = boot_root / "Boot"

        if not dry_run:
            try:
                dest_boot_dir.mkdir(parents=True, exist_ok=True)
            except (PermissionError, OSError) as pe:
                errors.append(f"Permission denied creating boot directory: {pe}. Root privileges required.")
                return False, actions, errors

        # 1. Copy bootmgr to filesystem root
        bootmgr_src = self._find_file_case_insensitive(src_pcat_dir, "bootmgr")
        if bootmgr_src:
            bootmgr_target = boot_root / "bootmgr"
            actions.append(f"Copy {bootmgr_src.name} -> {bootmgr_target}")
            if not dry_run:
                try:
                    shutil.copy2(bootmgr_src, bootmgr_target)
                except Exception as ex:
                    errors.append(f"Failed to copy bootmgr: {ex}")
        else:
            errors.append(f"Required Windows boot file 'bootmgr' not found in {src_pcat_dir}")

        # 2. Copy supporting PCAT files into \\Boot (optional: WinRE/memtest only)
        for filename in ["boot.sdi", "memtest.exe"]:
            src_file = self._find_file_case_insensitive(src_pcat_dir, filename)
            if not src_file:
                actions.append(f"Optional file '{filename}' not present in Windows source; skipping (WinRE/memtest only)")
                continue
            target_file = dest_boot_dir / filename
            actions.append(f"Copy {src_file.name} -> {target_file}")
            if not dry_run:
                try:
                    shutil.copy2(src_file, target_file)
                except Exception as ex:
                    errors.append(f"Failed to copy {src_file.name}: {ex}")

        # 3. Copy Fonts folder if present
        src_fonts = self._find_dir_case_insensitive(src_pcat_dir, "Fonts")
        if src_fonts and src_fonts.exists():
            target_fonts = dest_boot_dir / "Fonts"
            actions.append(f"Copy directory {src_fonts.name} -> {target_fonts}")
            if not dry_run:
                swap_err = self._swap_dir(src_fonts, target_fonts)
                if swap_err:
                    errors.append(f"Failed to copy Fonts directory: {swap_err}")

        success = len(errors) == 0
        return success, actions, errors
