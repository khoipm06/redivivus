"""
UEFI NVRAM boot manager: inspects, creates, and reorders UEFI boot entries via efibootmgr.
"""

import re
import subprocess
from pathlib import Path
from typing import List, Optional, Tuple

from redivivus.models import EfiBootEntry, PartitionInfo
from redivivus.scanner import SystemScanner


class NvramManager:
    """Manages UEFI NVRAM firmware boot entries using efibootmgr."""

    DEFAULT_LABEL = "Windows Boot Manager"
    DEFAULT_LOADER_PATH = "\\EFI\\Microsoft\\Boot\\bootmgfw.efi"

    def __init__(self, run_cmd_fn=None):
        self._run_cmd = run_cmd_fn or self._default_run_cmd

    @staticmethod
    def _default_run_cmd(cmd: List[str]) -> Tuple[int, str, str]:
        try:
            p = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
                timeout=60,
            )
            return p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired:
            return 124, "", f"Command timed out: {' '.join(cmd)}"
        except FileNotFoundError:
            return 127, "", f"Command not found: {cmd[0]}"
        except Exception as ex:
            return 1, "", str(ex)

    _GPT_GUID_RE = re.compile(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    )

    @classmethod
    def _gpt_guid_key(cls, value: Optional[str]) -> str:
        """Normalize a 128-bit GPT GUID for comparison; returns '' for non-GUID ids (e.g. MBR)."""
        if not value:
            return ""
        cleaned = str(value).strip().strip("{}").lower()
        if cls._GPT_GUID_RE.fullmatch(cleaned):
            return cleaned
        return ""

    def get_entries(self) -> Tuple[List[EfiBootEntry], List[str]]:
        """Reads current EFI boot entries and boot order."""
        ret, stdout, stderr = self._run_cmd(["efibootmgr", "-v"])
        if ret != 0:
            return [], []
        return SystemScanner.parse_efibootmgr_output(stdout)

    def find_windows_entry(
        self,
        entries: List[EfiBootEntry],
        part_uuid: Optional[str] = None,
    ) -> Optional[EfiBootEntry]:
        """
        Find the Windows Boot Manager entry, preferring entries that point at the
        target ESP's partition GUID.

        Matching rules:
        - If the target ESP's PARTUUID is known and an entry has a parsed HD() partition
          GUID, only an exact GUID match qualifies as "the" Windows entry for this ESP.
          Label matches pointing at a different partition (stale entry for a deleted or
          replaced disk) are deliberately ignored so a correct entry gets created.
        - Entries without a parseable GUID fall back to the label/path heuristic
          (legacy firmware output formats).
        """
        target_key = self._gpt_guid_key(part_uuid)
        fallback: Optional[EfiBootEntry] = None
        for entry in entries:
            if not entry.is_windows_manager():
                continue
            entry_key = self._gpt_guid_key(entry.partition_guid)
            if target_key and entry_key:
                if entry_key == target_key:
                    return entry
                # Stale/elsewhere entry: do not hijack it for this ESP
                continue
            if fallback is None:
                fallback = entry
        return fallback

    @staticmethod
    def planned_commands(
        existing_entry: Optional[EfiBootEntry],
        current_order: List[str],
        set_first: bool,
        create_cmd: List[str],
    ) -> List[List[str]]:
        """The exact efibootmgr commands an update will run, in order.

        Shared by the recovery plan (so the preview cannot promise a command
        the executor will not run) and by create_or_update_windows_entry.
        """
        if existing_entry is None:
            return [list(create_cmd)]
        commands: List[List[str]] = []
        if not existing_entry.active:
            commands.append(["efibootmgr", "-a", "-b", existing_entry.boot_num])
        if set_first and (not current_order or current_order[0] != existing_entry.boot_num):
            new_order = [existing_entry.boot_num] + [x for x in current_order if x != existing_entry.boot_num]
            commands.append(["efibootmgr", "-o", ",".join(new_order)])
        return commands

    def create_or_update_windows_entry(
        self,
        esp_partition: PartitionInfo,
        label: str = DEFAULT_LABEL,
        loader_path: str = DEFAULT_LOADER_PATH,
        set_first: bool = False,
        dry_run: bool = False,
    ) -> Tuple[bool, List[str], List[str]]:
        """
        Creates or updates a Windows Boot Manager NVRAM entry.
        Returns: (success, actions_taken, errors)
        """
        actions: List[str] = []
        errors: List[str] = []

        entries, current_order = self.get_entries()
        target_part_uuid = getattr(esp_partition, "part_uuid", None)
        existing_win = self.find_windows_entry(entries, part_uuid=target_part_uuid)

        target_disk = esp_partition.disk
        target_part_num = esp_partition.part_num

        if existing_win is None:
            target_key = self._gpt_guid_key(target_part_uuid)
            stale = [
                e for e in entries
                if e.is_windows_manager()
                and self._gpt_guid_key(e.partition_guid)
                and self._gpt_guid_key(e.partition_guid) != target_key
            ] if target_key else []
            if stale:
                actions.append(
                    "Ignoring stale Windows boot entry/entries pointing at a different partition "
                    f"({', '.join('Boot' + e.boot_num for e in stale)}); creating one for this ESP."
                )

        if existing_win:
            boot_num = existing_win.boot_num
            actions.append(f"Found existing Windows boot entry: Boot{boot_num} ({existing_win.label})")

            planned = self.planned_commands(existing_win, current_order, set_first, [])
            activate_cmd = next((c for c in planned if c[1] == "-a"), None)
            order_cmd = next((c for c in planned if c[1] == "-o"), None)

            # Activate entry if inactive
            if activate_cmd:
                actions.append(f"Activate Boot{boot_num}: {' '.join(activate_cmd)}")
                if not dry_run:
                    ret, stdout, stderr = self._run_cmd(activate_cmd)
                    if ret != 0:
                        errors.append(f"Failed to activate Boot{boot_num}: {stderr.strip()}")

            # Check if boot order needs adjustment
            if order_cmd:
                actions.append(f"Set boot order (Windows first): {' '.join(order_cmd)}")
                if not dry_run:
                    ret, stdout, stderr = self._run_cmd(order_cmd)
                    if ret != 0:
                        errors.append(f"Failed to set boot order: {stderr.strip()}")

            return len(errors) == 0, actions, errors

        # No entry exists: create new entry
        create_cmd = [
            "efibootmgr",
            "-c",
            "-d",
            target_disk,
            "-p",
            str(target_part_num),
            "-L",
            label,
            "-l",
            loader_path,
        ]
        actions.append(f"Create NVRAM entry: {' '.join(create_cmd)}")

        if not dry_run:
            ret, stdout, stderr = self._run_cmd(create_cmd)
            if ret != 0:
                errors.append(f"efibootmgr failed: {stderr.strip() or stdout.strip()}")
                return False, actions, errors

            # Re-read entries to verify creation
            updated_entries, updated_order = self.get_entries()
            new_win = self.find_windows_entry(updated_entries, part_uuid=target_part_uuid)
            if new_win is None:
                errors.append(
                    "efibootmgr reported success but the new Windows entry was not found on re-read; "
                    "check firmware settings and boot order manually."
                )
                return False, actions, errors

            actions.append(f"Successfully verified created entry Boot{new_win.boot_num}")
            if set_first:
                if updated_order and updated_order[0] != new_win.boot_num:
                    new_order = [new_win.boot_num] + [x for x in updated_order if x != new_win.boot_num]
                    order_cmd = ["efibootmgr", "-o", ",".join(new_order)]
                    actions.append(f"Set boot order (Windows first): {' '.join(order_cmd)}")
                    ret, _, stderr = self._run_cmd(order_cmd)
                    if ret != 0:
                        errors.append(f"Failed to set boot order: {stderr.strip()}")
            else:
                # Linux efibootmgr -c automatically inserts new entry at index 0.
                # When set_first is False, restore initial boot order with new entry appended at the end.
                if current_order and (updated_order and updated_order[0] == new_win.boot_num):
                    new_order = [x for x in current_order if x != new_win.boot_num] + [new_win.boot_num]
                    order_cmd = ["efibootmgr", "-o", ",".join(new_order)]
                    actions.append(f"Preserve boot order (Linux first, Windows appended): {' '.join(order_cmd)}")
                    ret, _, stderr = self._run_cmd(order_cmd)
                    if ret != 0:
                        errors.append(f"Failed to set boot order: {stderr.strip()}")
                    actions.append(
                        "Note: Windows Boot Manager is at the end of the firmware boot order. "
                        "If your firmware boots straight to Linux, select Windows once from the "
                        "firmware boot menu or re-run with --set-first."
                    )

        return len(errors) == 0, actions, errors
