"""
BCD (Boot Configuration Data) management engine for Windows bootloader recovery.
Handles copying, generating, and configuring BCD registry hives on Linux.
"""

import os
import shutil
import struct
import subprocess
import uuid
from pathlib import Path
from typing import Optional, Tuple, Dict, Any, List

from redivivus.models import BootMode, PartitionInfo
from redivivus.templates.bcd_data import get_uefi_bcd_template, get_pcat_bcd_template


class BcdManager:
    """Manages Windows BCD registry hives."""

    BOOTMGR_GUID = "{9dea862c-5cdd-4e70-acc1-f32b344d4795}"
    WINDOWS_LOADER_GUID = "{b012b84d-c47c-4ed5-b722-c0c42163e569}"
    DEFAULT_LOADER_GUID = WINDOWS_LOADER_GUID
    RESUME_LOADER_GUID = "{0c334284-9a41-4de1-99b3-a7e87e8ff07e}"
    MEMTEST_GUID = "{b2721d73-1db4-4c62-bf78-c548a880142d}"
    LEGACY_LOADER_GUID = "{7619dcc9-fafe-11d9-b411-000476eba25f}"

    # Standard BCD Element Hex IDs
    ELEM_APP_DEVICE = "11000001"
    ELEM_APP_PATH = "12000002"
    ELEM_DESCRIPTION = "12000004"
    ELEM_PREFERRED_LOCALE = "12000005"
    ELEM_INHERIT_OBJECTS = "14000006"
    ELEM_OS_DEVICE = "21000001"
    ELEM_SYSTEM_ROOT = "22000002"
    ELEM_DEFAULT_OBJECT = "23000003"
    ELEM_DISPLAY_ORDER = "24000001"
    ELEM_BOOT_SEQUENCE = "24000002"
    ELEM_TIMEOUT = "25000004"
    ELEM_NX_POLICY = "25000020"
    ELEM_PAE_POLICY = "25000021"

    def __init__(self, run_cmd_fn=None):
        self._run_cmd = run_cmd_fn or self._default_run_cmd
        # Human-readable detail for the last failure, for surfacing to the caller.
        self.last_error: Optional[str] = None

    @staticmethod
    def _default_run_cmd(cmd: List[str], input_str: Optional[str] = None) -> Tuple[int, str, str]:
        try:
            env = os.environ.copy()
            env["HOME"] = "/tmp"
            p = subprocess.run(
                cmd,
                input=input_str,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
                env=env,
                timeout=30,
            )
            return p.returncode, p.stdout, p.stderr
        except FileNotFoundError:
            return 127, "", f"Command not found: {cmd[0]}"
        except subprocess.TimeoutExpired:
            return 124, "", f"Command timed out: {' '.join(cmd)}"
        except Exception as ex:
            return 1, "", str(ex)

    def is_valid_hive(self, bcd_path: Path) -> bool:
        """Verifies if the given file exists and has the MS Windows Registry 'regf' magic header."""
        p = Path(bcd_path)
        if not p.exists() or p.stat().st_size < 4096:
            return False
        try:
            with open(p, "rb") as f:
                header = f.read(4)
                return header == b"regf"
        except (IOError, PermissionError):
            return False

    @staticmethod
    def construct_partition_device_element(
        part_uuid: Optional[str] = None,
        disk_guid: Optional[str] = None,
        partition_offset: int = 0,
        disk_signature: Any = 0,
        is_gpt: bool = True,
        **kwargs,
    ) -> bytes:
        """
        Constructs an 88-byte (0x58 bytes) Windows BCD HardDisk Partition device element.

        For GPT: 88 bytes:
          offset 0x10=0x06 (type, LE uint32)
          offset 0x18=0x48 (size, LE uint32)
          offset 0x20=16 bytes PARTUUID (little endian GUID format)
          offset 0x38=16 bytes Disk GUID (little endian GUID format)
        For MBR: 88 bytes:
          offset 0x10=0x05 (type, LE uint32)
          offset 0x18=0x48 (size, LE uint32)
          offset 0x20=8 bytes partition start offset (LE uint64)
          offset 0x38=4 bytes disk MBR signature (LE uint32)
        """
        # Disambiguate if positional arguments were passed (e.g. disk_signature as arg 2)
        if isinstance(disk_guid, (int, float)) and not disk_signature:
            disk_signature = int(disk_guid)
            disk_guid = None
        if not disk_guid and isinstance(disk_signature, str) and "-" in disk_signature:
            disk_guid = disk_signature
        if not disk_guid and "disk_uuid" in kwargs:
            disk_guid = kwargs["disk_uuid"]

        data = bytearray(88)
        if is_gpt:
            struct.pack_into("<I", data, 0x10, 0x06)
            struct.pack_into("<I", data, 0x18, 0x48)
            if part_uuid:
                try:
                    data[0x20:0x30] = uuid.UUID(str(part_uuid).strip("{}")).bytes_le
                except (ValueError, AttributeError):
                    pass
            if disk_guid:
                try:
                    data[0x38:0x48] = uuid.UUID(str(disk_guid).strip("{}")).bytes_le
                except (ValueError, AttributeError):
                    pass
        else:
            struct.pack_into("<I", data, 0x10, 0x05)
            struct.pack_into("<I", data, 0x18, 0x48)
            struct.pack_into("<Q", data, 0x20, int(partition_offset))
            sig_val = 0
            if isinstance(disk_signature, int):
                sig_val = disk_signature
            elif isinstance(disk_signature, str):
                try:
                    sig_val = int(
                        disk_signature,
                        16 if disk_signature.startswith(("0x", "0X")) or any(c in disk_signature for c in "abcdefABCDEF") else 10
                    )
                except ValueError:
                    sig_val = 0
            struct.pack_into("<I", data, 0x38, sig_val & 0xFFFFFFFF)
        return bytes(data)

    def deploy_bcd(
        self,
        target_path: Path,
        source_template: Optional[Path] = None,
        boot_mode: BootMode = BootMode.UEFI,
        windows_partition: Optional[PartitionInfo] = None,
        esp_partition: Optional[PartitionInfo] = None,
        description: str = "Windows",
        timeout: int = 10,
    ) -> bool:
        """
        Deploys a BCD hive to the target destination (e.g. ESP/EFI/Microsoft/Boot/BCD or /Boot/BCD).
        Prioritizes the Windows disk's BCD-Template, then falls back to bundled canonical templates.
        """
        target_path = Path(target_path)
        source_template = Path(source_template) if source_template else None
        try:
            target_path.parent.mkdir(parents=True, exist_ok=True)
        except (IOError, OSError, PermissionError):
            return False

        copied = False
        if source_template and source_template.exists() and self.is_valid_hive(source_template):
            try:
                shutil.copy2(source_template, target_path)
                copied = True
            except (IOError, OSError, PermissionError):
                copied = False

        if not copied:
            # Use bundled canonical template
            raw_bytes = get_uefi_bcd_template() if boot_mode == BootMode.UEFI else get_pcat_bcd_template()
            try:
                with open(target_path, "wb") as f:
                    f.write(raw_bytes)
            except (IOError, OSError, PermissionError):
                return False

        # Synthesize complete BCD parameters and device elements
        configured = self.configure_bcd(
            target_path=target_path,
            boot_mode=boot_mode,
            windows_partition=windows_partition,
            esp_partition=esp_partition,
            description=description,
            timeout=timeout,
        )
        if not configured:
            if not self.last_error:
                self.last_error = "BCD configuration step failed without a detailed error"
            return False

        if not self.is_valid_hive(target_path):
            self.last_error = f"BCD target {target_path} failed hive validation after configuration"
            return False
        return True

    def configure_bcd(
        self,
        target_path: Path,
        boot_mode: BootMode = BootMode.UEFI,
        windows_partition: Optional[PartitionInfo] = None,
        esp_partition: Optional[PartitionInfo] = None,
        description: str = "Windows",
        timeout: int = 10,
    ) -> bool:
        """
        Customizes BCD entries.
        Uses hivexsh to synthesize a complete BCD hive with bootmgr and Windows OS Loader;
        without hivexsh it falls back to in-place binary patching of the bundled template.
        """
        self.last_error = None
        target_path = Path(target_path)
        hivex_bin = shutil.which("hivexsh")
        if hivex_bin:
            return self._configure_with_hivex(
                target_path=target_path,
                boot_mode=boot_mode,
                windows_partition=windows_partition,
                esp_partition=esp_partition,
                description=description,
                timeout=timeout,
            )

        # Fallback: in-place binary template patch when hivexsh is unavailable.
        # Both fallbacks fail loudly (self.last_error) whenever they cannot produce
        # a fully configured hive; they never return success for a half-configured one.
        if boot_mode == BootMode.UEFI:
            return self._patch_uefi_template_binary(
                target_path=target_path,
                windows_partition=windows_partition,
                esp_partition=esp_partition,
            )

        return self._patch_pcat_template_binary(
            target_path=target_path,
            windows_partition=windows_partition,
            esp_partition=esp_partition,
        )

    @staticmethod
    def _device_placeholder(device_type: int) -> bytes:
        """88-byte zeroed partition device element of the given BCD device type."""
        return (
            b"\x00" * 16
            + device_type.to_bytes(4, "little")
            + b"\x00" * 4
            + b"\x48\x00\x00\x00"
            + b"\x00" * 60
        )

    def _hive_has_boot_objects(self, content: bytes) -> bool:
        """True when the raw hive contains the boot manager and Windows loader objects."""
        for guid in (self.BOOTMGR_GUID, self.WINDOWS_LOADER_GUID):
            if guid.encode("ascii") not in content and guid.encode("utf-16le") not in content:
                return False
        return True

    def _patch_uefi_template_binary(
        self,
        target_path: Path,
        windows_partition: Optional[PartitionInfo] = None,
        esp_partition: Optional[PartitionInfo] = None,
    ) -> bool:
        """In-place binary replacement of null 88-byte partition device elements in canonical UEFI template."""
        # Mirror _configure_with_hivex: when only one partition is known, the other
        # device element is derived from it instead of being left zeroed.
        esp_partition = esp_partition or windows_partition
        windows_partition = windows_partition or esp_partition
        if not (windows_partition and esp_partition):
            self.last_error = (
                "Binary BCD patch requires the Windows or ESP partition info "
                "(device elements cannot be left zero)."
            )
            return False
        have_guids = (
            esp_partition.part_uuid
            and esp_partition.disk_guid
            and windows_partition.part_uuid
            and windows_partition.disk_guid
        )
        if not have_guids:
            self.last_error = (
                "Binary BCD patch requires GPT partition UUIDs and disk GUIDs for both the Windows "
                "partition and the ESP (MBR/partial data is not supported by the fallback patcher)."
            )
            return False
        if not target_path.exists():
            self.last_error = f"BCD target {target_path} does not exist for in-place patching"
            return False
        try:
            content = bytearray(target_path.read_bytes())
            placeholder = self._device_placeholder(0x06)
            count = content.count(placeholder)
            if count == 0:
                return self._accept_configured_hive(content, (esp_partition, windows_partition))
            if count != 3:
                self.last_error = (
                    f"BCD template placeholder mismatch (expected 3 unconfigured device elements, "
                    f"found {count}); refusing to report an unconfigured hive as success. "
                    "Install hivex (hivexsh) to configure the BCD properly."
                )
                return False

            esp_elem = self.construct_partition_device_element(
                part_uuid=esp_partition.part_uuid,
                disk_guid=esp_partition.disk_guid,
                partition_offset=getattr(esp_partition, "partition_offset", 0),
                disk_signature=getattr(esp_partition, "disk_signature", 0),
                is_gpt=True,
            )
            win_elem = self.construct_partition_device_element(
                part_uuid=windows_partition.part_uuid,
                disk_guid=windows_partition.disk_guid,
                partition_offset=getattr(windows_partition, "partition_offset", 0),
                disk_signature=getattr(windows_partition, "disk_signature", 0),
                is_gpt=True,
            )

            pos1 = content.find(placeholder)
            content[pos1 : pos1 + 88] = esp_elem

            pos2 = content.find(placeholder, pos1 + 88)
            content[pos2 : pos2 + 88] = win_elem

            pos3 = content.find(placeholder, pos2 + 88)
            content[pos3 : pos3 + 88] = win_elem

            if content.count(placeholder) != 0:
                self.last_error = "Binary BCD patch left unconfigured device elements behind."
                return False

            target_path.write_bytes(bytes(content))
            return self.is_valid_hive(target_path)
        except Exception as ex:
            self.last_error = f"Binary BCD patch failed: {ex}"
            return False

    def _patch_pcat_template_binary(
        self,
        target_path: Path,
        windows_partition: Optional[PartitionInfo] = None,
        esp_partition: Optional[PartitionInfo] = None,
    ) -> bool:
        """In-place binary replacement of null MBR device elements in the canonical PCAT template."""
        windows_partition = windows_partition or esp_partition
        if not windows_partition:
            self.last_error = (
                "Binary PCAT BCD patch requires the Windows partition info "
                "(MBR start offset and disk signature); install hivex (hivexsh) "
                "to configure the BCD properly."
            )
            return False
        partition_offset = getattr(windows_partition, "partition_offset", None)
        disk_signature = getattr(windows_partition, "disk_signature", None)
        if not partition_offset or not disk_signature:
            self.last_error = (
                "Binary PCAT BCD patch requires the MBR partition start offset and disk signature of "
                f"{windows_partition.device}; install hivex (hivexsh) to configure the BCD properly."
            )
            return False
        if not target_path.exists():
            self.last_error = f"BCD target {target_path} does not exist for in-place patching"
            return False
        try:
            content = bytearray(target_path.read_bytes())
            placeholder = self._device_placeholder(0x05)
            count = content.count(placeholder)
            if count == 0:
                return self._accept_configured_hive(content, (windows_partition,))
            elem = self.construct_partition_device_element(
                partition_offset=partition_offset,
                disk_signature=disk_signature,
                is_gpt=False,
            )
            # Every device element of the PCAT template addresses the Windows partition
            # (boot manager, Windows loader and legacy loader share one MBR disk).
            content = content.replace(placeholder, elem)
            target_path.write_bytes(bytes(content))
            return self.is_valid_hive(target_path)
        except Exception as ex:
            self.last_error = f"Binary PCAT BCD patch failed: {ex}"
            return False

    def _accept_configured_hive(self, content: bytes, partitions: Tuple[PartitionInfo, ...]) -> bool:
        """Accept an already configured hive (no placeholders left) only when it is usable.

        A source hive that is already configured cannot be re-pointed without hivexsh,
        so it is accepted only when it still references the requested partitions.
        """
        if not self._hive_has_boot_objects(content):
            self.last_error = (
                "BCD template has no unconfigured device elements and does not contain the boot "
                "manager objects; install hivex (hivexsh) to configure the BCD properly."
            )
            return False
        for part in partitions:
            if self._partition_reference_present(content, part) is False:
                self.last_error = (
                    f"BCD template is already configured for a different layout and does not "
                    f"reference partition {getattr(part, 'part_uuid', None) or getattr(part, 'device', '?')}; "
                    f"reconfiguration requires hivex (hivexsh)."
                )
                return False
        return True

    def _configure_with_hivex(
        self,
        target_path: Path,
        boot_mode: BootMode = BootMode.UEFI,
        windows_partition: Optional[PartitionInfo] = None,
        esp_partition: Optional[PartitionInfo] = None,
        description: str = "Windows",
        timeout: int = 10,
    ) -> bool:
        """Uses hivexsh to synthesize complete BCD registry objects and elements."""
        # 1. Construct ESP device element
        if esp_partition:
            is_gpt = (esp_partition.pttype.lower() != "dos") if esp_partition.pttype else (boot_mode == BootMode.UEFI)
            esp_elem = self.construct_partition_device_element(
                part_uuid=esp_partition.part_uuid,
                disk_guid=esp_partition.disk_guid,
                partition_offset=getattr(esp_partition, "partition_offset", 0),
                disk_signature=getattr(esp_partition, "disk_signature", 0),
                is_gpt=is_gpt,
            )
        elif windows_partition:
            is_gpt = (windows_partition.pttype.lower() != "dos") if windows_partition.pttype else (boot_mode == BootMode.UEFI)
            esp_elem = self.construct_partition_device_element(
                part_uuid=windows_partition.part_uuid,
                disk_guid=windows_partition.disk_guid,
                partition_offset=getattr(windows_partition, "partition_offset", 0),
                disk_signature=getattr(windows_partition, "disk_signature", 0),
                is_gpt=is_gpt,
            )
        else:
            esp_elem = self.construct_partition_device_element(is_gpt=(boot_mode == BootMode.UEFI))

        # 2. Construct Windows OS partition device element
        if windows_partition:
            is_gpt = (windows_partition.pttype.lower() != "dos") if windows_partition.pttype else (boot_mode == BootMode.UEFI)
            win_elem = self.construct_partition_device_element(
                part_uuid=windows_partition.part_uuid,
                disk_guid=windows_partition.disk_guid,
                partition_offset=getattr(windows_partition, "partition_offset", 0),
                disk_signature=getattr(windows_partition, "disk_signature", 0),
                is_gpt=is_gpt,
            )
        elif esp_partition:
            is_gpt = (esp_partition.pttype.lower() != "dos") if esp_partition.pttype else (boot_mode == BootMode.UEFI)
            win_elem = self.construct_partition_device_element(
                part_uuid=esp_partition.part_uuid,
                disk_guid=esp_partition.disk_guid,
                partition_offset=getattr(esp_partition, "partition_offset", 0),
                disk_signature=getattr(esp_partition, "disk_signature", 0),
                is_gpt=is_gpt,
            )
        else:
            win_elem = self.construct_partition_device_element(is_gpt=(boot_mode == BootMode.UEFI))

        # Hive element names are matched case-insensitively by Windows; normalize
        # so mixed-case source templates don't trigger spurious 'add' collisions.
        norm = lambda s: s.strip().lower()

        # 3. Query existing objects to avoid 'add: File exists'
        ret, stdout, _ = self._run_cmd(["hivexsh", str(target_path)], input_str="cd \\Objects\nls\n")
        existing_objs = {norm(line) for line in stdout.splitlines() if line.strip().startswith("{")}

        # Query existing elements for bootmgr
        existing_bootmgr_elems = set()
        if norm(self.BOOTMGR_GUID) in existing_objs:
            ret, stdout, _ = self._run_cmd(
                ["hivexsh", str(target_path)],
                input_str=f"cd \\Objects\\{self.BOOTMGR_GUID}\\Elements\nls\n",
            )
            existing_bootmgr_elems = {norm(line) for line in stdout.splitlines() if line.strip()}

        # Query existing elements for OS loader
        existing_loader_elems = set()
        if norm(self.WINDOWS_LOADER_GUID) in existing_objs:
            ret, stdout, _ = self._run_cmd(
                ["hivexsh", str(target_path)],
                input_str=f"cd \\Objects\\{self.WINDOWS_LOADER_GUID}\\Elements\nls\n",
            )
            existing_loader_elems = {norm(line) for line in stdout.splitlines() if line.strip()}

        cmds: List[str] = []

        def set_elem(elem_id: str, val_line: str, existing_set: set):
            if norm(elem_id) not in existing_set:
                cmds.append(f"add {elem_id}")
            cmds.append(f"cd {elem_id}")
            cmds.append("setval 1")
            cmds.append("Element")
            cmds.append(val_line)
            cmds.append("cd ..")

        # 4. Configure {9dea862c-5cdd-4e70-acc1-f32b344d4795} (bootmgr)
        cmds.append("cd \\Objects")
        if norm(self.BOOTMGR_GUID) not in existing_objs:
            cmds.append(f"add {self.BOOTMGR_GUID}")
            cmds.append(f"cd {self.BOOTMGR_GUID}")
            cmds.append("add Elements")
        else:
            cmds.append(f"cd {self.BOOTMGR_GUID}")
        cmds.append("cd Elements")

        esp_hex = ",".join(f"{b:02x}" for b in esp_elem)
        bootmgr_path = "\\EFI\\Microsoft\\Boot\\bootmgfw.efi" if boot_mode == BootMode.UEFI else "\\bootmgr"
        multi_sz = (self.WINDOWS_LOADER_GUID + "\x00\x00").encode("utf-16le")
        display_order_hex = ",".join(f"{b:02x}" for b in multi_sz)
        timeout_hex = ",".join(f"{b:02x}" for b in bytes([max(0, min(timeout, 255))]))

        set_elem(self.ELEM_APP_DEVICE, f"hex:3:{esp_hex}", existing_bootmgr_elems)
        set_elem(self.ELEM_APP_PATH, f"string:{bootmgr_path}", existing_bootmgr_elems)
        set_elem(self.ELEM_DESCRIPTION, "string:Windows Boot Manager", existing_bootmgr_elems)
        set_elem(self.ELEM_DEFAULT_OBJECT, f"string:{self.WINDOWS_LOADER_GUID}", existing_bootmgr_elems)
        set_elem(self.ELEM_DISPLAY_ORDER, f"hex:7:{display_order_hex}", existing_bootmgr_elems)
        set_elem(self.ELEM_TIMEOUT, f"hex:3:{timeout_hex}", existing_bootmgr_elems)

        # 5. Configure {b012b84d-c47c-4ed5-b722-c0c42163e569} (Windows OS Loader)
        cmds.append("cd \\Objects")
        if norm(self.WINDOWS_LOADER_GUID) not in existing_objs:
            cmds.append(f"add {self.WINDOWS_LOADER_GUID}")
            cmds.append(f"cd {self.WINDOWS_LOADER_GUID}")
            cmds.append("add Elements")
        else:
            cmds.append(f"cd {self.WINDOWS_LOADER_GUID}")
        cmds.append("cd Elements")

        win_hex = ",".join(f"{b:02x}" for b in win_elem)
        app_path = "\\windows\\system32\\winload.efi" if boot_mode == BootMode.UEFI else "\\windows\\system32\\winload.exe"

        set_elem(self.ELEM_APP_DEVICE, f"hex:3:{win_hex}", existing_loader_elems)
        set_elem(self.ELEM_APP_PATH, f"string:{app_path}", existing_loader_elems)
        set_elem(self.ELEM_DESCRIPTION, f"string:{description or 'Windows'}", existing_loader_elems)
        set_elem(self.ELEM_OS_DEVICE, f"hex:3:{win_hex}", existing_loader_elems)
        set_elem(self.ELEM_SYSTEM_ROOT, "string:\\windows", existing_loader_elems)
        set_elem(self.ELEM_DEFAULT_OBJECT, f"string:{self.RESUME_LOADER_GUID}", existing_loader_elems)
        set_elem(self.ELEM_NX_POLICY, "hex:3:00", existing_loader_elems)

        cmds.append("commit")
        script = "\n".join(cmds) + "\n"

        ret, stdout, stderr = self._run_cmd(["hivexsh", "-w", str(target_path)], input_str=script)
        if ret != 0:
            detail = (stderr or stdout or "").strip().splitlines()
            self.last_error = "hivexsh: " + (detail[-1] if detail else f"exit code {ret}")
            return False
        return True

    def _partition_reference_present(self, content: bytes, partition: PartitionInfo) -> Optional[bool]:
        """Whether a raw hive references the given partition (None if not verifiable).

        MBR hives carry the partition start offset and the disk signature inside
        the 88-byte device element; GPT hives carry the partition GUID.
        """
        if partition is None:
            return None
        if getattr(partition, "pttype", "gpt").lower() == "dos":
            offset = getattr(partition, "partition_offset", 0)
            signature = getattr(partition, "disk_signature", 0)
            if not offset or not signature:
                return None
            element = self.construct_partition_device_element(
                partition_offset=offset, disk_signature=signature, is_gpt=False
            )
            return element in content
        if partition.part_uuid:
            try:
                needle = uuid.UUID(str(partition.part_uuid).strip("{}")).bytes_le
            except (ValueError, AttributeError, TypeError):
                return None
            return needle in content
        return None

    def references_partition(self, bcd_path: Path, partition: Optional[PartitionInfo]) -> Optional[bool]:
        """True/False if the hive references the given partition, None if not verifiable."""
        try:
            content = Path(bcd_path).read_bytes()
        except OSError:
            return None
        return self._partition_reference_present(content, partition)

    @staticmethod
    def bcd_contains_guid(bcd_path: Path, guid: str) -> Optional[bool]:
        """True/False if the raw hive contains the GUID in Windows little-endian byte form,
        or None when the check is not applicable (non-GUID partition scheme, unreadable file).

        BCD stores GUIDs as raw 16-byte little-endian values inside REG_BINARY elements,
        so a raw byte search is a reliable, tool-independent presence check.
        """
        try:
            needle = uuid.UUID(str(guid).strip("{}")).bytes_le
        except (ValueError, AttributeError, TypeError):
            # Not a 128-bit GUID (e.g. MBR disk signature): cannot check, don't fail closed.
            return None
        try:
            return needle in Path(bcd_path).read_bytes()
        except OSError:
            return None

    def inspect_bcd(self, bcd_path: Path) -> Dict[str, Any]:
        """Reads high-level diagnostic metadata from BCD hive."""
        bcd_path = Path(bcd_path)
        valid = self.is_valid_hive(bcd_path)
        size = bcd_path.stat().st_size if bcd_path.exists() else 0
        has_bootmgr = False
        has_default = False

        if valid:
            try:
                with open(bcd_path, "rb") as f:
                    content = f.read()
                    has_bootmgr = (
                        self.BOOTMGR_GUID.encode("utf-16le") in content
                        or self.BOOTMGR_GUID.encode("ascii") in content
                    )
                    has_default = (
                        self.WINDOWS_LOADER_GUID.encode("utf-16le") in content
                        or self.WINDOWS_LOADER_GUID.encode("ascii") in content
                        or self.DEFAULT_LOADER_GUID.encode("utf-16le") in content
                        or self.DEFAULT_LOADER_GUID.encode("ascii") in content
                        or b"winload" in content
                    )
            except Exception:
                pass

        return {
            "path": str(bcd_path),
            "valid_hive": valid,
            "size_bytes": size,
            "has_bootmgr_guid": has_bootmgr,
            "has_default_guid": has_default,
        }
