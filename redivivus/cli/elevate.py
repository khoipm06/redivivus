"""Privilege elevation helpers for redivivus commands."""

import argparse
import os
import shutil
import sys

from redivivus.colors import bold_red, bold_yellow, yellow, cyan

def is_root() -> bool:
    """Checks if current process has root / UID 0 privileges."""
    return getattr(os, "geteuid", lambda: 0)() == 0


def elevate_privileges() -> bool:
    """Attempts to re-execute the current process with root privileges via sudo or pkexec."""
    sudo_bin = shutil.which("sudo") or shutil.which("pkexec")
    if not sudo_bin:
        print(bold_red("\n[!] Error: Neither 'sudo' nor 'pkexec' found in system PATH."))
        print("    Please run the recovery command as root:")
        print(f"    sudo {sys.executable} -m redivivus " + " ".join(sys.argv[1:]))
        return False

    orig_args = sys.argv[1:]
    if sys.argv[0].endswith("__main__.py") or (not os.path.isabs(sys.argv[0]) and "redivivus" in sys.argv[0]):
        re_exec = [sudo_bin, sys.executable, "-m", "redivivus"] + orig_args
    elif sys.argv[0].endswith(".py"):
        re_exec = [sudo_bin, sys.executable, sys.argv[0]] + orig_args
    else:
        re_exec = [sudo_bin, sys.argv[0]] + orig_args

    print(cyan(f"\n[*] Elevating privileges with {os.path.basename(sudo_bin)}..."))
    try:
        os.execvp(sudo_bin, re_exec)
    except OSError as e:
        print(bold_red(f"\n[!] Failed to elevate privileges via {sudo_bin}: {e}"))
        print("    Please re-run the command directly with root privileges.")
        return False
    return True


def ensure_root_privileges(args: argparse.Namespace) -> bool:
    """Ensures root privileges are present, prompting to elevate or auto-elevating if -y."""
    if is_root():
        return True

    if getattr(args, "yes", False):
        return elevate_privileges()

    if not sys.stdin.isatty():
        print(bold_red("\n[!] Error: Root privileges are required to perform bootloader recovery."))
        print("    Please re-run with 'sudo' or specify '-y' to elevate automatically.")
        return False

    print(bold_yellow("\n[!] Root privileges are required to modify EFI bootloader files."))
    try:
        reply = input("Elevate privileges using sudo? [Y/n]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print("\nOperation cancelled.")
        return False

    if reply in ("", "y", "yes"):
        return elevate_privileges()

    print(bold_red("\nRecovery cancelled: Root privileges are required to write EFI files."))
    return False
