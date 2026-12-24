#!/usr/bin/env python3
"""Secure File Shredder - CLI & Bilingual Interactive Menu."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List

from shredder import PROFILES, ShredResult, shred_directory, shred_file


def _format_size(num_bytes: int) -> str:
    size = float(num_bytes)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if size < 1024.0 or unit == "GiB":
            return f"{int(size)} B" if unit == "B" else f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{num_bytes} B"


def _print_result(res: ShredResult) -> None:
    if res.dry_run:
        print(
            f"  [DRY-RUN] {res.path} ({_format_size(res.size_bytes)}) -> "
            f"{len(res.pass_names)} passes: {', '.join(res.pass_names)}"
        )
        return

    action = "shredded & deleted" if res.deleted else "overwritten (kept)"
    verify_tag = " | verified" if res.verified else ""
    print(
        f"  [OK] {res.path} ({_format_size(res.size_bytes)}) -> "
        f"{res.passes_completed} passes ({action}{verify_tag})"
    )


def build_parser() -> argparse.ArgumentParser:
    profile_list = list(PROFILES.keys()) + ["random"]
    parser = argparse.ArgumentParser(
        prog="secure-file-shredder",
        description=(
            "Secure File Shredder - Overwrite sensitive files with multiple passes of "
            "random/structured data before deleting to hinder data recovery."
        ),
    )
    parser.add_argument(
        "targets",
        nargs="+",
        help="One or more file or directory paths to shred",
    )
    parser.add_argument(
        "-p",
        "--profile",
        choices=profile_list,
        default="dod",
        help="Overwrite profile: fast (1 pass), dod (3 passes), dod7 (7 passes), random (3 passes). Default: dod",
    )
    parser.add_argument(
        "-n",
        "--passes",
        type=int,
        default=None,
        help="Custom number of CSPRNG random overwrite passes (overrides --profile)",
    )
    parser.add_argument(
        "-z",
        "--zero",
        action="store_true",
        help="Add a final pass of zeros (0x00) to mask shredding traces",
    )
    parser.add_argument(
        "-v",
        "--verify",
        action="store_true",
        help="Verify overwritten content on disk after final pass",
    )
    parser.add_argument(
        "-r",
        "--recursive",
        action="store_true",
        help="Recursively shred all files inside target directories",
    )
    parser.add_argument(
        "--no-delete",
        action="store_true",
        help="Overwrite file data without deleting the file afterwards",
    )
    parser.add_argument(
        "--no-rename",
        action="store_true",
        help="Skip random filename obfuscation before unlinking",
    )
    parser.add_argument(
        "-f",
        "--force",
        action="store_true",
        help="Force overwriting read-only files",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview targets and overwrite passes without modifying or deleting files",
    )
    parser.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help="Skip interactive confirmation prompt",
    )
    return parser


def _confirm_targets(targets: List[str], delete: bool) -> bool:
    action_en = "PERMANENTLY SHRED AND DELETE" if delete else "PERMANENTLY OVERWRITE"
    action_vi = "GHI DE VA XOA VINH VIEN" if delete else "GHI DE VINH VIEN"
    print(f"\n[WARNING / CANH BAO] You are about to {action_en} ({action_vi}):")
    for t in targets:
        print(f"  - {t}")
    answer = input("Type 'YES' to confirm / Nhap 'YES' de xac nhan: ").strip()
    return answer == "YES"


def run_cli(args: argparse.Namespace) -> int:
    delete = not args.no_delete

    if not args.dry_run and not args.yes:
        if not _confirm_targets(args.targets, delete=delete):
            print("Operation cancelled / Da huy thao tac.")
            return 0

    all_results: List[ShredResult] = []
    for raw_target in args.targets:
        path = Path(raw_target)
        if path.is_dir():
            if not args.recursive:
                raise IsADirectoryError(
                    f"'{path}' is a directory. Pass -r/--recursive to shred directories."
                )
            dir_results = shred_directory(
                path,
                profile=args.profile,
                passes=args.passes,
                final_zero=args.zero,
                verify=args.verify,
                delete=delete,
                obfuscate_name=not args.no_rename,
                force=args.force,
                dry_run=args.dry_run,
            )
            all_results.extend(dir_results)
        else:
            res = shred_file(
                path,
                profile=args.profile,
                passes=args.passes,
                final_zero=args.zero,
                verify=args.verify,
                delete=delete,
                obfuscate_name=not args.no_rename,
                force=args.force,
                dry_run=args.dry_run,
            )
            all_results.append(res)

    for res in all_results:
        _print_result(res)

    total_bytes = sum(r.size_bytes for r in all_results)
    label = "previewed" if args.dry_run else "processed"
    print(f"\nSummary: {len(all_results)} file(s) {label}, total {_format_size(total_bytes)}.")
    return 0


def interactive_menu() -> None:
    """Launch bilingual interactive terminal menu."""
    banner = """
==================================================================
   SECURE FILE SHREDDER | HUY FILE AN TOAN NHIEU LOP
==================================================================
  Profiles / Che do ghi de:
    - fast   : 1 pass random (CSPRNG)
    - dod    : 3 passes (0x00 -> 0xFF -> random) [DoD 5220.22-M]
    - dod7   : 7 passes (DoD 5220.22-M ECE)
    - random : Custom N random passes
==================================================================
"""
    print(banner)
    while True:
        target = input("File or folder path (or 'q' to quit) / Duong dan ('q' de thoat): ").strip().strip('"')
        if not target or target.lower() == "q":
            print("Goodbye! / Tam biet!")
            break

        try:
            path = Path(target)
            if not path.exists():
                print(f"[Error / Loi] Path not found: {path}\n")
                continue

            profile = input("Profile [fast / dod / dod7 / random] (default: dod): ").strip().lower() or "dod"
            custom_passes = None
            if profile == "random":
                custom_passes = int(input("Number of random passes / So luot ghi de (>= 1): ").strip())

            zero_ans = input("Add final zero (0x00) pass? [y/N]: ").strip().lower() == "y"
            verify_ans = input("Verify after overwrite? [y/N]: ").strip().lower() == "y"
            dry_ans = input("Dry-run preview only? / Chi xem truoc? [y/N]: ").strip().lower() == "y"
            force_ans = input("Force overwrite read-only files? [y/N]: ").strip().lower() == "y"

            if not dry_ans and not _confirm_targets([str(path)], delete=True):
                print("Cancelled / Da huy.\n")
                continue

            if path.is_dir():
                results = shred_directory(
                    path,
                    profile=profile,
                    passes=custom_passes,
                    final_zero=zero_ans,
                    verify=verify_ans,
                    delete=True,
                    force=force_ans,
                    dry_run=dry_ans,
                )
            else:
                results = [
                    shred_file(
                        path,
                        profile=profile,
                        passes=custom_passes,
                        final_zero=zero_ans,
                        verify=verify_ans,
                        delete=True,
                        force=force_ans,
                        dry_run=dry_ans,
                    )
                ]

            print()
            for res in results:
                _print_result(res)
            print()
        except Exception as exc:
            print(f"\n[Error / Loi]: {exc}\n")


def main() -> int:
    if len(sys.argv) == 1:
        interactive_menu()
        return 0

    parser = build_parser()
    args = parser.parse_args()
    try:
        return run_cli(args)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
