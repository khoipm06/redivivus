# Redivivus

> **Universal Windows Bootloader Recovery Tool from Linux without WinPE**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python: 3.8+](https://img.shields.io/badge/Python-3.8%2B-green.svg)](pyproject.toml)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero%20Python%20Wheels-brightgreen.svg)](redivivus)

---

## Overview

When Windows fails to boot in a dual-boot or rescue scenario—due to a formatted or corrupted EFI System Partition (ESP), damaged BCD registry hive, lost motherboard NVRAM boot entries, or broken Master Boot Record—the standard recommendation is to find a secondary Windows PC, download an official multi-gigabyte ISO, create a bootable USB drive, boot into Windows PE / Recovery Environment, and run `bcdboot.exe`.

**Redivivus** solves this natively from Linux. It rebuilds and restores complete Windows bootloaders (both **UEFI / GPT** and **Legacy BIOS / MBR**) directly from any running Linux system or live rescue USB (Ubuntu, Debian, Fedora, Arch, Alpine, SystemRescue), **without requiring Windows installation media or WinPE**.

---

## How It Works

### The Architectural Insight
Windows already maintains a complete, pristine library of bootloader binaries, font rendering engines, and localized MUI resources on the Windows system partition itself:
- **UEFI Boot Assets**: Located at `C:\Windows\Boot\EFI\` (`bootmgfw.efi`, `bootmgr.efi`, `boot.sdi`, `memtest.efi`, `Fonts/`, `Resources/`).
- **Legacy BIOS Assets**: Located at `C:\Windows\Boot\PCAT\` (`bootmgr`, `boot.sdi`, `memtest.exe`, `Fonts/`).
- **Canonical BCD Skeleton**: Located at `C:\Windows\System32\config\BCD-Template`.

This internal directory is the exact source repository that Windows' own `bcdboot.exe` utility copies from. **Redivivus** orchestrates this process natively in Linux, deploying files, synthesizing BCD hives, and registering UEFI firmware NVRAM boot entries.

```
+-----------------------------------------------------------------------------------+
|                            TARGET MACHINE STORAGE                                 |
|                                                                                   |
|  +-------------------------------+             +-------------------------------+  |
|  | Windows Partition (NTFS)      |             | EFI System Partition (FAT32)  |  |
|  |                               |             |                               |  |
|  | \Windows\Boot\EFI\            |   DEPLOY    | \EFI\Microsoft\Boot\          |  |
|  |   - bootmgfw.efi  ------------+------------>|   - bootmgfw.efi              |  |
|  |   - bootmgr.efi   ------------+------------>|   - bootmgr.efi               |  |
|  |   - boot.sdi      ------------+------------>|   - boot.sdi                  |  |
|  |   - Fonts\        ------------+------------>|   - Fonts\                    |  |
|  |   - en-US\        ------------+------------>|   - en-US\                    |  |
|  |                               |             |                               |  |
|  | \Windows\System32\config\     |   SYNTH     |                               |  |
|  |   - BCD-Template  ------------+------------>|   - BCD (Registry Hive)       |  |
|  +-------------------------------+             |                               |  |
|                                                | \EFI\Boot\                    |  |
|                                                |   - bootx64.efi (Fallback)    |  |
|                                                +---------------+---------------+  |
|                                                                |                  |
|                                                                v REGISTER         |
|                                                +-------------------------------+  |
|                                                | Motherboard UEFI NVRAM        |  |
|                                                |   - Boot000X: Windows Boot Mgr|  |
|                                                +-------------------------------+  |
+-----------------------------------------------------------------------------------+
```

---

## Key Features

1. **Zero External Python Dependencies**: Built entirely using the Python 3 standard library. Runs out-of-the-box on live rescue USBs without installing third-party pip wheels.
2. **Universal Boot Support**:
   - **UEFI / GPT**: Deploys `bootmgfw.efi`, sets up localized fonts/resources, creates valid BCD, and installs standard `\EFI\Boot\bootx64.efi` fallback loader.
   - **Legacy BIOS / MBR**: Deploys `bootmgr` to partition root, supporting assets to `\Boot\`, creates the legacy PCAT BCD hive, and repairs the MBR boot loader (item 8).
3. **Automated Partition & OS Discovery**: Scans all block devices, identifies Windows installations with their product version (read from the `SOFTWARE` registry hive via `hivexget`, falling back to license strings and the partition label), discovers candidate ESPs, and inspects NVRAM entries.
4. **Resilient BCD Synthesis & Device Elements**: Deploys `BCD-Template` from the Windows installation or bundled canonical templates. Uses `hivexsh` to synthesize complete Windows Boot Manager (`{9dea862c-5cdd-4e70-acc1-f32b344d4795}`) and Windows OS Loader (`{b012b84d-c47c-4ed5-b722-c0c42163e569}`) objects, configuring 88-byte (`0x58`) HardDisk Partition device elements (GPT partition/disk GUIDs with Windows mixed-endian encoding, or MBR offsets and disk signatures), `winload` application paths, system root, and multi-string display order. Without `hivexsh`, both UEFI and BIOS recoveries fall back to an in-place binary patch of the bundled template; if the template cannot be configured, the recovery fails loudly instead of deploying an unbootable BCD.
5. **Dual-Boot Boot Order Preservation & NVRAM Integration**: Inspects existing entries via `efibootmgr`, revives inactive entries, and registers Windows Boot Manager. By default the existing boot order is preserved (Windows is appended, not moved ahead of Linux); pass `--set-first` to prioritize Windows. Existing entries are matched to this ESP by partition GUID, so stale entries pointing at a deleted disk are replaced instead of reused.
6. **Hardware Firmware Fallback Strategy**: Buggy UEFI firmware on many laptops ignores or wipes NVRAM entries; Redivivus automatically installs the standard fallback loader (`\EFI\Boot\bootx64.efi`) ensuring guaranteed bootability.
7. **Pre-flight Safety Backups**: Automatically creates timestamped backups of existing `EFI/Microsoft` directories, the legacy boot chain (`\Boot` and `bootmgr`), and the MBR before modifying any files. Backups go to `/var/backups/redivivus` (or `--backup-dir`), never to the target partition.
8. **MBR Boot Repair (BIOS)**: Writes an original, clean-room MBR boot loader (no Microsoft code) that locates the 0x80-marked active partition and chainloads its boot sector via int 13h EDD. The loader is written only when the disk provably cannot boot — a missing `0x55AA` signature or a blank code area; third-party boot code (e.g. GRUB) is preserved unless `--force-mbr` is given, the active flag of a working third-party chain is never moved unless `--force-boot-flag`, and GPT disks are never touched.
9. **Dry-Run Simulation**: `--dry-run` previews every planned action, target file, and shell command without altering disk state.

---

## Installation & Requirements

### System Requirements
- Linux kernel with block device access (`lsblk`, `blkid`).
- Python 3.8 or higher (zero external Python pip wheels required).
- `efibootmgr` (for UEFI NVRAM operations; standard on almost all distributions).
- `hivex` / `hivexsh` (recommended for deep BCD hive element synthesis; falls back to bundled templates if absent).
- NTFS read/write support (`ntfs-3g` or kernel `ntfs3`).
- FAT32 support (`vfat` kernel module).

### Running Directly (No Installation)
```bash
git clone https://github.com/khoipm06/redivivus.git
cd redivivus

# Run directly via python module
sudo python3 -m redivivus scan
```

### Installation via pip
```bash
sudo pip install .
sudo redivivus scan
```

---

## Command-Line Usage

### 1. Scan System Storage
Discovers all block devices, Windows installations, EFI partitions, and firmware boot entries:

```bash
sudo redivivus scan
```

Output format (example synthetic mock report on generic dual-boot storage):
```text
================================================================================
  Redivivus Hardware & Boot Diagnostic Report
================================================================================

  • Firmware Environment : UEFI
  • Detected Boot Mode   : UEFI
  • Total Partitions     : 3

[ 1. Detected Windows Installations ]
┌────────────────┬──────────────┬──────┬────────┬──────────────┬───────────────┐
│ Device         │ Product      │ UEFI │ Legacy │ BCD-Template │ Mount         │
├────────────────┼──────────────┼──────┼────────┼──────────────┼───────────────┤
│ /dev/sda2      │ Windows 11   │ Yes  │  Yes   │    Found     │ /mnt/windows  │
└────────────────┴──────────────┴──────┴────────┴──────────────┴───────────────┘

[ 2. Detected EFI System Partitions (ESP) ]
┌────────────────┬──────────────┬────────┬────────┬───────┬────────┬───────────┐
│ Device         │ Disk         │ Part # │ FSType │ Label │   Size │ Mount     │
├────────────────┼──────────────┼────────┼────────┼───────┼────────┼───────────┤
│ /dev/sda1      │ /dev/sda     │   1    │  vfat  │ ESP   │ 512.0M │ /boot/efi │
└────────────────┴──────────────┴────────┴────────┴───────┴────────┴───────────┘

[ 3. UEFI NVRAM Boot Entries ]
┌──────────┬────────┬──────────────────────┬──────────────────────┬────────────┐
│ Boot #   │ Active │ Label                │ File Path            │ Is Windows │
├──────────┼────────┼──────────────────────┼──────────────────────┼────────────┤
│ Boot0001 │   *    │ Linux Boot Manager   │ \EFI\systemd\systemd │     No     │
│          │        │                      │ -bootx64.efi         │            │
│ Boot0002 │   *    │ Windows Boot Manager │ \EFI\Microsoft\Boot\ │    Yes     │
│          │        │                      │ bootmgfw.efi         │            │
└──────────┴────────┴──────────────────────┴──────────────────────┴────────────┘

  • Boot Order: 0001 -> 0002
```

> [!NOTE]
> The table above is a synthetic mock fixture demonstrating layout and columns. Redivivus dynamically inspects real connected block devices and filesystems at runtime.

For scripting or automated pipelines, output JSON:
```bash
sudo redivivus scan --json
```

---

### 2. Diagnose Boot Health
Checks partition layouts and identifies common failure modes (missing ESP, inactive NVRAM entry, missing BCD):

```bash
sudo redivivus diagnose
```

---

### 3. Recover Windows Bootloader

#### Automated Recovery (Interactive Confirmation)
```bash
sudo redivivus recover
```

#### Non-Interactive Recovery (for scripts / headless rescue)
```bash
sudo redivivus recover --yes
```

#### Safe Dry-Run Simulation (No Changes Made)
```bash
sudo redivivus recover --dry-run
```

#### Explicit Target Selection
When multiple Windows or ESP partitions exist:
```bash
sudo redivivus recover --win /dev/sda2 --esp /dev/sda1 --mode UEFI -y
```

#### Available Flags
| Flag | Description |
| ---- | ----------- |
| `--win <dev>` | Specify Windows OS partition (e.g. `/dev/sda2`) |
| `--esp <dev>` | Specify target EFI System Partition (e.g. `/dev/sda1`) |
| `--mode <AUTO\|UEFI\|BIOS>` | Force boot mode (defaults to `AUTO`) |
| `--dry-run` | Simulate and preview all actions without writing to disk |
| `--no-fallback` | Skip deploying `\EFI\Boot\bootx64.efi` |
| `--force-fallback` | Overwrite a non-Windows fallback loader (GRUB/shim) at `\EFI\Boot\bootx64.efi` |
| `--no-nvram` | Skip modifying motherboard UEFI NVRAM entries |
| `--no-backup` | Skip pre-flight safety backup of existing boot files |
| `--no-mbr` | Skip MBR boot-code repair and the active boot flag (BIOS mode) |
| `--force-mbr` | Overwrite a third-party MBR boot code (e.g. GRUB) with the Windows-compatible one |
| `--force-boot-flag` | Move the active boot flag to the Windows partition even when another boot chain (e.g. GRUB) is active |
| `--force-esp` | Accept a FAT partition that lacks the EFI System Partition type GUID as the `--esp` target |
| `--rebuild-bcd` | Regenerate the BCD instead of keeping one that is valid and already targets this Windows install |
| `--backup-dir <dir>` | Where pre-flight backups are stored (default: `/var/backups/redivivus` for root, otherwise a per-user temp directory). Backups are never written to the ESP itself |
| `-y`, `--yes` | Confirm prompts automatically and elevate with sudo when root privileges are required |

`redivivus scan` also accepts `--json` for machine-readable output.

Cancelling the confirmation prompt exits with status 1. Recovery only reports success when the deployed boot files verify and the BCD hive validates; a failed BCD or deploy step is an error, not a warning. Pre-flight backups are taken before any boot files are modified; if the backup cannot be created, recovery aborts without touching the ESP. The plan lists the destination of every backup and the exact `efibootmgr` command that will run, so what the prompt shows is what the recovery does.

---

## Verification & Testing

Redivivus includes an exhaustive unit and integration test suite covering:
- Parsing of diverse `lsblk` and `blkid` formats.
- Real-world `efibootmgr -v` multi-boot firmwares.
- Binary BCD registry hive validation and synthesis.
- Filesystem asset deployment and case-insensitive matching.
- Pre-flight backup and post-recovery verification pipelines.
- The MBR boot loader boots and chainloads a partition's VBR under QEMU (skipped automatically when QEMU is unavailable).

## Legacy BIOS / MBR repair

For BIOS systems, `recover` copies the boot files, backs up the existing boot chain, marks the Windows partition active, writes an original clean-room MBR boot loader, deploys `bootmgr` and the PCAT BCD, and verifies the result.

The MBR code is a clean-room implementation written for this project (see `redivivus/mbr.asm`). It is **not** a copy of Microsoft's `bootsect.exe` code; it implements the same publicly documented mechanism — locate the `0x80`-marked primary partition and chainload its boot sector. The disk signature and partition table are preserved, the original sector is backed up before writing (aborting if the backup fails), and GPT disks are never touched.

The repair trigger is liveness, not guesswork: the loader is written only when the disk provably cannot boot, which means a missing `0x55AA` signature or a blank code area. Third-party boot code (e.g. GRUB) cannot be proven broken from the MBR alone, so it is preserved unless `--force-mbr` is passed. The active flag is moved only when the disk carries the Redivivus loader — which cannot boot Windows without it — or when `--force-boot-flag` is passed; a working third-party chain keeps its active partition.

The BCD is left alone when it is valid and already references the Windows partition and this ESP; a missing, corrupt, or pointing-elsewhere hive is rebuilt, and `--rebuild-bcd` always rebuilds. The tool does **not** repair a damaged VBR or `boot.sdi`; those come from the Windows installation itself and are copied verbatim.

Run the test suite:
```bash
python3 -m unittest discover tests
```

---

## Safety & Ethics

Redivivus is built with defense-in-depth safety:
- **Non-destructive Scanning**: `scan` and `diagnose` never modify block devices.
- **Read-Only Probing**: Inspects Windows partitions via read-only mounts.
- **Automatic Backups**: Preserves prior boot structures prior to modification.
- **Fail-Safe Checks**: Verifies binary headers and PE32+ structures before marking any operation complete.

---

## License

This project is licensed under the [MIT License](LICENSE).
